import type { KanonCredentialRevocationState, KanonRevocationRecord, KanonRevocationRecordContent } from './records'
import type { KanonHolderReader, KanonPoseidon, KanonV2Client, SyncedCredential } from '@ajna-inc/kanon-sdk/v2'
import type { AgentContext } from '@credo-ts/core'

import {
  ACTIVATION_START_BLOCK_OFFSET,
  CHUNK_SIZE,
  KanonRevocationError,
  chunkIndexOf,
  findLeafIndex,
  loadKanonPoseidon,
  syncCredential,
} from '@ajna-inc/kanon-sdk/v2'

import { KanonClientService } from '../ledger'

import { findRevocationRecord, findRevocationRecords, updateRevocationRecord } from './records'

export const ACTIVATION_TIMEOUT_MS = 60 * 60 * 1000

export interface KanonCredentialRevocationStatus {
  credentialId: string
  credDefId: string
  state: KanonCredentialRevocationState
  leafIndex?: number
  syncedBlock?: number
  error?: string
}

export interface KanonProofMaterial {
  record: KanonRevocationRecord
  synced: SyncedCredential
}

function statusOf(record: KanonRevocationRecord): KanonCredentialRevocationStatus {
  const c = record.content
  return {
    credentialId: c.credentialId ?? '',
    credDefId: c.credDefId,
    state: c.state,
    ...(c.leafIndex === undefined ? {} : { leafIndex: c.leafIndex }),
    ...(c.syncedBlock === undefined ? {} : { syncedBlock: c.syncedBlock }),
    ...(c.error === undefined ? {} : { error: c.error }),
  }
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

function isLeafMismatch(e: unknown): e is KanonRevocationError {
  return e instanceof KanonRevocationError && e.code === 'leafMismatch'
}

/**
 * The client as `findLeafIndex` sees it. The leaf check reads the 256 leaf chunk instead of `leafAt(index)`, so the
 * RPC never learns the exact index (F71), and `scannedTo` is the head the scan really ran to.
 */
function activationReader(client: KanonV2Client): { reader: KanonHolderReader; scannedTo: () => number | undefined } {
  let head: number | undefined
  const reader: KanonHolderReader = {
    getLatestBlock: async () => {
      const block = await client.getLatestBlock()
      head = block.number
      return block
    },
    findLeafInserted: (credDefId, fromBlock, toBlock) => client.findLeafInserted(credDefId, fromBlock, toBlock),
    getRevocationLeaf: async (credDefId, index, blockTag) =>
      (await client.getRevocationChunk(credDefId, chunkIndexOf(index), blockTag)).leaves[index & (CHUNK_SIZE - 1)],
    getRevocationRegistryState: (credDefId, blockTag) => client.getRevocationRegistryState(credDefId, blockTag),
    getRevocationChunk: (credDefId, chunkIndex, blockTag) => client.getRevocationChunk(credDefId, chunkIndex, blockTag),
  }
  return { reader, scannedTo: () => head }
}

function restartActivation(c: KanonRevocationRecordContent): void {
  delete c.leafIndex
  delete c.circuit
  delete c.syncedBlock
  delete c.root
  delete c.revEpoch
  c.startBlock = c.issuedStartBlock ?? c.startBlock
  c.state = 'activating'
}

/** Holder activation and chunk sync (REVOCATION.md section 6 steps 3 and 4). Reads RPC only. */
export class KanonRevocationSyncService {
  private readonly locks = new Map<string, Promise<unknown>>()
  private timer?: ReturnType<typeof setInterval>

  public constructor(private readonly clientService: KanonClientService) {}

  public start(agentContext: AgentContext): void {
    this.stop()
    const run = (): void => {
      this.refreshAll(agentContext).catch((e: unknown) => agentContext.config.logger.warn(`kanon revocation sync failed: ${message(e)}`))
    }
    setTimeout(run, 0).unref?.()
    const interval = this.clientService.config.revocationSyncIntervalMs
    if (interval > 0) {
      this.timer = setInterval(run, interval)
      this.timer.unref?.()
    }
  }

  public stop(): void {
    if (this.timer !== undefined) clearInterval(this.timer)
    this.timer = undefined
  }

  public async status(agentContext: AgentContext, credentialId: string): Promise<KanonCredentialRevocationStatus | null> {
    const record = await findRevocationRecord(agentContext, { credentialId })
    return record === null ? null : statusOf(record)
  }

  public async refresh(agentContext: AgentContext, credentialId: string): Promise<KanonCredentialRevocationStatus | null> {
    return this.locked(credentialId, async () => {
      const record = await findRevocationRecord(agentContext, { credentialId })
      if (record === null) return null
      await this.sync(agentContext, record).catch((e: unknown) => {
        agentContext.config.logger.warn(`kanon revocation sync of ${credentialId} failed: ${message(e)}`)
      })
      return statusOf(record)
    })
  }

  public async refreshAll(agentContext: AgentContext): Promise<KanonCredentialRevocationStatus[]> {
    const records = [
      ...(await findRevocationRecords(agentContext, { state: 'activating' })),
      ...(await findRevocationRecords(agentContext, { state: 'active' })),
      ...(await findRevocationRecords(agentContext, { state: 'failed' })).filter((r) => r.content.leaf !== undefined),
    ]
    const out: KanonCredentialRevocationStatus[] = []
    for (const r of records) {
      const s = await this.refresh(agentContext, r.content.credentialId as string)
      if (s !== null) out.push(s)
    }
    return out
  }

  /** Fresh sync right before a proof. Throws unless the credential is active and live. */
  public async proofMaterial(agentContext: AgentContext, credentialId: string): Promise<KanonProofMaterial> {
    return this.locked(credentialId, async () => {
      const record = await findRevocationRecord(agentContext, { credentialId })
      if (record === null) {
        throw new KanonRevocationError('unbound', `credential ${credentialId} has no Kanon holder commitment, it cannot prove non-revocation`)
      }
      const synced = await this.sync(agentContext, record)
      const state = record.content.state
      if (synced === null || state !== 'active') {
        const detail = record.content.error === undefined ? '' : `: ${record.content.error}`
        throw new KanonRevocationError(`credential_${state}`, `credential ${credentialId} is ${state}${detail}`)
      }
      return { record, synced }
    })
  }

  // Only a credential with no leaf (credDefMismatch, unsupportedCredential) is final. The chain is the authority, so
  // revoked and failed records are read again: one wrong RPC answer must not brick a live credential (F53, F73).
  private async sync(agentContext: AgentContext, record: KanonRevocationRecord): Promise<SyncedCredential | null> {
    const c = record.content
    if (c.leaf === undefined) return null
    const client = await this.clientService.client()
    const poseidon = await loadKanonPoseidon()
    const leaf = BigInt(c.leaf)

    if (c.leafIndex !== undefined) {
      try {
        return await this.syncLeaf(agentContext, record, client, poseidon, leaf)
      } catch (e) {
        if (!isLeafMismatch(e)) throw e
        restartActivation(c)
      }
    }
    if (!(await this.activate(agentContext, record, client, leaf))) return null
    return this.syncLeaf(agentContext, record, client, poseidon, leaf)
  }

  private async activate(agentContext: AgentContext, record: KanonRevocationRecord, client: KanonV2Client, leaf: bigint): Promise<boolean> {
    const c = record.content
    const { reader, scannedTo } = activationReader(client)
    let found: Awaited<ReturnType<typeof findLeafIndex>>
    try {
      found = await findLeafIndex(reader, { credDefId: c.credDefId, leaf, startBlock: c.startBlock })
    } catch (e) {
      if (!isLeafMismatch(e)) throw e
      c.state = 'failed'
      c.error = `revocation registration failed: ${e.message}`
      await updateRevocationRecord(agentContext, record)
      return false
    }
    if (found === null) {
      const head = scannedTo()
      if (head !== undefined) c.startBlock = Math.max(c.startBlock, head - ACTIVATION_START_BLOCK_OFFSET)
      if (c.state !== 'failed' && Date.now() - (c.storedAt ?? Date.now()) > ACTIVATION_TIMEOUT_MS) {
        c.state = 'failed'
        c.error = `revocation registration failed: no LeafInserted for this credential within ${ACTIVATION_TIMEOUT_MS / 60000} minutes`
      }
      await updateRevocationRecord(agentContext, record)
      return false
    }
    c.leafIndex = found.index
    c.circuit = (await client.getRevocationRegistryState(c.credDefId)).circuit
    c.state = 'active'
    delete c.error
    return true
  }

  private async syncLeaf(
    agentContext: AgentContext,
    record: KanonRevocationRecord,
    client: KanonV2Client,
    poseidon: KanonPoseidon,
    leaf: bigint
  ): Promise<SyncedCredential | null> {
    const c = record.content
    const synced = await syncCredential(client, poseidon, { credDefId: c.credDefId, leafIndex: c.leafIndex as number, leaf })
    c.syncedBlock = synced.blockNumber
    c.root = synced.root.toString()
    c.revEpoch = synced.revEpoch
    c.state = synced.revoked ? 'revoked' : 'active'
    await updateRevocationRecord(agentContext, record)
    return synced.revoked ? null : synced
  }

  private async locked<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(key) ?? Promise.resolve()
    const run = previous.then(fn, fn)
    const tail = run.catch(() => undefined)
    this.locks.set(key, tail)
    try {
      return await run
    } finally {
      if (this.locks.get(key) === tail) this.locks.delete(key)
    }
  }
}
