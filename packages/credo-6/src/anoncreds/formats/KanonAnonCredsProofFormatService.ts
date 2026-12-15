import type { KanonCredentialRevocationState } from '../../revocation/records'
import type {
  AnonCredsCredentialsForProofRequest,
  AnonCredsDidCommProofFormat,
  AnonCredsProof,
  AnonCredsProofRequest,
  AnonCredsSelectedCredentials,
} from '@credo-ts/anoncreds'
import type { AgentContext, DependencyManager } from '@credo-ts/core'
import type {
  DidCommFormatCreateRequestOptions,
  DidCommInboundMessageContext,
  DidCommProofExchangeRecord,
  DidCommProofFormatAcceptProposalOptions,
  DidCommProofFormatAcceptRequestOptions,
  DidCommProofFormatAutoRespondProposalOptions,
  DidCommProofFormatAutoRespondRequestOptions,
  DidCommProofFormatCreateReturn,
  DidCommProofFormatGetCredentialsForRequestOptions,
  DidCommProofFormatGetCredentialsForRequestReturn,
  DidCommProofFormatProcessPresentationOptions,
  DidCommProofFormatSelectCredentialsForRequestOptions,
  DidCommProofFormatSelectCredentialsForRequestReturn,
} from '@credo-ts/didcomm'

import { KanonRevocationError, NONREV_REFERENT } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsDidCommProofFormatService } from '@credo-ts/anoncreds'
import { CredoError, JsonEncoder } from '@credo-ts/core'
import {
  DidCommAttachment,
  DidCommAttachmentData,
  DidCommMessageHandlerRegistry,
  DidCommPresentationProblemReportReason,
  DidCommPresentationV2ProblemReportMessage,
  DidCommProofState,
  DidCommProofsModuleConfig,
} from '@credo-ts/didcomm'

import { KanonModuleConfig } from '../../KanonModuleConfig'
import {
  PENDING_NONREV_VALUE,
  hasNonRevReferent,
  pastDateCredDefs,
  refusePastDate,
  withNonRevReferent,
  withoutNonRevReferent,
} from '../../revocation/proofRequest'
import { findRevocationRecord } from '../../revocation/records'

type Format = AnonCredsDidCommProofFormat

function rebuiltAttachment(attachment: DidCommAttachment, request: AnonCredsProofRequest): DidCommAttachment {
  return new DidCommAttachment({
    id: attachment.id,
    mimeType: 'application/json',
    data: new DidCommAttachmentData({ base64: JsonEncoder.toBase64(request) }),
  })
}

function strippedAttachment(attachment: DidCommAttachment): DidCommAttachment {
  const request = attachment.getDataAsJson<AnonCredsProofRequest>()
  return rebuiltAttachment(attachment, { ...request, requested_attributes: withoutNonRevReferent(request.requested_attributes ?? {}) })
}

function withPendingNonRev(request: AnonCredsProofRequest, selected: AnonCredsSelectedCredentials): AnonCredsSelectedCredentials {
  if (!hasNonRevReferent(request.requested_attributes ?? {})) return selected
  const { [NONREV_REFERENT]: _attribute, ...attributes } = selected.attributes
  return {
    ...selected,
    attributes,
    selfAttestedAttributes: { ...selected.selfAttestedAttributes, [NONREV_REFERENT]: PENDING_NONREV_VALUE },
  }
}

interface Match {
  credentialId: string
  revoked?: boolean
}

const RANK: Record<KanonCredentialRevocationState, number> = { active: 0, activating: 1, requested: 1, failed: 1, revoked: 2 }

/**
 * Sets `revoked` on KNR-2 credentials from their stored state, which stock Credo leaves undefined, and moves live
 * ones first. The stock order (newest first) stays within each rank. No chain read: `createProof` syncs anyway.
 */
async function withKanonRevocationState(
  agentContext: AgentContext,
  found: AnonCredsCredentialsForProofRequest,
  filterRevoked: boolean
): Promise<AnonCredsCredentialsForProofRequest> {
  const states = new Map<string, Promise<KanonCredentialRevocationState | undefined>>()
  const stateOf = (credentialId: string): Promise<KanonCredentialRevocationState | undefined> => {
    let state = states.get(credentialId)
    if (state === undefined) {
      state = findRevocationRecord(agentContext, { credentialId }).then((r) => r?.content.state)
      states.set(credentialId, state)
    }
    return state
  }
  const order = async <T extends Match>(matches: T[]): Promise<T[]> => {
    const ranked = await Promise.all(
      matches.map(async (m) => {
        const state = await stateOf(m.credentialId)
        const match = state === undefined ? m : { ...m, revoked: state === 'revoked' }
        return { match, rank: match.revoked === true ? RANK.revoked : state === undefined ? RANK.active : RANK[state] }
      })
    )
    const sorted = ranked.sort((a, b) => a.rank - b.rank).map((r) => r.match)
    return filterRevoked ? sorted.filter((m) => m.revoked !== true) : sorted
  }
  const each = async <T extends Match>(byReferent: Record<string, T[]>): Promise<Record<string, T[]>> =>
    Object.fromEntries(await Promise.all(Object.entries(byReferent).map(async ([referent, matches]) => [referent, await order(matches)] as const)))
  return { attributes: await each(found.attributes), predicates: await each(found.predicates) }
}

function firstUsable<T extends Match>(kind: 'attributes' | 'predicates', referent: string, matches: T[], filterRevoked: boolean): T {
  const usable = filterRevoked ? matches.filter((m) => m.revoked !== true) : matches
  if (usable.length > 0) return usable[0]
  if (matches.length > 0) throw new KanonRevocationError('credential_revoked', `every credential that matches ${referent} is revoked`)
  throw new CredoError(`Unable to automatically select requested ${kind}.`)
}

const refusals = new WeakMap<object, { proofRecord: DidCommProofExchangeRecord; reason: string }>()

/** An app that calls `acceptRequest` itself sends nothing, so only the dispatcher path, which sends the report, abandons. */
export async function abandonRefusedProofExchange(inbound: DidCommInboundMessageContext, next: () => Promise<void>): Promise<void> {
  try {
    await next()
  } catch (e) {
    const refusal = refusals.get(e as object)
    if (refusal !== undefined && inbound.connection !== undefined) await abandon(inbound.agentContext, refusal.proofRecord, refusal.reason)
    throw e
  }
}

async function abandon(agentContext: AgentContext, proofRecord: DidCommProofExchangeRecord, reason: string): Promise<void> {
  const protocol = agentContext.dependencyManager.resolve(DidCommProofsModuleConfig).proofProtocols.find((p) => p.version === proofRecord.protocolVersion)
  if (protocol === undefined) return
  proofRecord.errorMessage = reason
  await protocol.updateState(agentContext, proofRecord, DidCommProofState.Abandoned).catch((e: unknown) => {
    agentContext.config.logger.warn(`kanon: could not abandon proof exchange ${proofRecord.id}: ${e instanceof Error ? e.message : String(e)}`)
  })
}

export function registerRefusalMiddleware(dependencyManager: DependencyManager): void {
  if (!dependencyManager.isRegistered(DidCommMessageHandlerRegistry)) return
  const registry = dependencyManager.resolve(DidCommMessageHandlerRegistry)
  if (!registry.messageHandlerMiddlewares.includes(abandonRefusedProofExchange)) registry.registerMessageHandlerMiddleware(abandonRefusedProofExchange)
}

/**
 * The AnonCreds proof format with the KNR-2 `kanon_nonrev` referent (REVOCATION.md section 6 step 5). Register it in
 * `DidCommProofV2Protocol({ proofFormats: [new KanonAnonCredsProofFormatService()] })`. The wrapped holder service
 * replaces the pending value with the proof.
 */
export class KanonAnonCredsProofFormatService extends AnonCredsDidCommProofFormatService {
  public override async createRequest(
    agentContext: AgentContext,
    options: DidCommFormatCreateRequestOptions<Format>
  ): Promise<DidCommProofFormatCreateReturn> {
    const anoncreds = options.proofFormats.anoncreds
    if (anoncreds === undefined) return super.createRequest(agentContext, options)
    refusePastDate(anoncreds)
    return super.createRequest(agentContext, {
      ...options,
      proofFormats: {
        ...options.proofFormats,
        anoncreds: { ...anoncreds, requested_attributes: withNonRevReferent(anoncreds.requested_attributes ?? {}) },
      },
    })
  }

  /** Stock `acceptProposal` copies the proposal, which never has `kanon_nonrev`, so VER-002 would always fail. */
  public override async acceptProposal(agentContext: AgentContext, options: DidCommProofFormatAcceptProposalOptions<Format>): Promise<DidCommProofFormatCreateReturn> {
    const created = await super.acceptProposal(agentContext, options)
    const request = created.attachment.getDataAsJson<AnonCredsProofRequest>()
    refusePastDate(request, options.proofRecord.createdAt)
    return {
      ...created,
      attachment: rebuiltAttachment(created.attachment, { ...request, requested_attributes: withNonRevReferent(request.requested_attributes ?? {}) }),
    }
  }

  /** The exchange's creation time is the request time, so a request for now can be answered later. */
  public override async processPresentation(agentContext: AgentContext, options: DidCommProofFormatProcessPresentationOptions): Promise<boolean> {
    if (!(await super.processPresentation(agentContext, options))) return false
    const request = options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()
    const failed = pastDateCredDefs(request, options.attachment.getDataAsJson<AnonCredsProof>(), options.proofRecord.createdAt)
    if (failed.length === 0) return true
    agentContext.config.logger.warn(`kanon: VER-002 failed: ${failed.map((id) => `kanon_rev_past_date::${id}`).join('; ')}`)
    return agentContext.dependencyManager.resolve(KanonModuleConfig).authorizationCheck === 'warn'
  }

  // A proposal never carries kanon_nonrev and the request always does, so both compare without it.
  public override async shouldAutoRespondToProposal(agentContext: AgentContext, options: DidCommProofFormatAutoRespondProposalOptions): Promise<boolean> {
    return super.shouldAutoRespondToProposal(agentContext, {
      ...options,
      proposalAttachment: strippedAttachment(options.proposalAttachment),
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
  }

  public override async shouldAutoRespondToRequest(agentContext: AgentContext, options: DidCommProofFormatAutoRespondRequestOptions): Promise<boolean> {
    return super.shouldAutoRespondToRequest(agentContext, {
      ...options,
      proposalAttachment: strippedAttachment(options.proposalAttachment),
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
  }

  /**
   * Stock matching plus KNR-2 state: live credentials come first, revoked ones are flagged and dropped unless
   * `filterByNonRevocationRequirements` is false.
   */
  public override async getCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatGetCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatGetCredentialsForRequestReturn<Format>> {
    const filterRevoked = options.proofFormats?.anoncreds?.filterByNonRevocationRequirements ?? true
    const found = await super.getCredentialsForRequest(agentContext, {
      ...options,
      requestAttachment: strippedAttachment(options.requestAttachment),
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    return withKanonRevocationState(agentContext, found, filterRevoked)
  }

  /** Stock selection reads its own matches, so it never sees KNR-2 state. This picks from the Kanon-aware list instead. */
  public override async selectCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatSelectCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatSelectCredentialsForRequestReturn<Format>> {
    const filterRevoked = options.proofFormats?.anoncreds?.filterByNonRevocationRequirements ?? true
    const found = await this.getCredentialsForRequest(agentContext, {
      proofRecord: options.proofRecord,
      requestAttachment: options.requestAttachment,
      proofFormats: { anoncreds: { filterByNonRevocationRequirements: false } },
    })
    const selected: AnonCredsSelectedCredentials = { attributes: {}, predicates: {}, selfAttestedAttributes: {} }
    for (const [referent, matches] of Object.entries(found.attributes)) {
      selected.attributes[referent] = firstUsable('attributes', referent, matches, filterRevoked)
    }
    for (const [referent, matches] of Object.entries(found.predicates)) {
      selected.predicates[referent] = firstUsable('predicates', referent, matches, filterRevoked)
    }
    return withPendingNonRev(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>(), selected)
  }

  public override async acceptRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatAcceptRequestOptions<Format>
  ): Promise<DidCommProofFormatCreateReturn> {
    try {
      const request = options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()
      const selected =
        options.proofFormats?.anoncreds ??
        (await this.selectCredentialsForRequest(agentContext, {
          proofRecord: options.proofRecord,
          requestAttachment: options.requestAttachment,
          proofFormats: { anoncreds: { filterByNonRevocationRequirements: true } },
        }))
      return await super.acceptRequest(agentContext, { ...options, proofFormats: { anoncreds: withPendingNonRev(request, selected) } })
    } catch (e) {
      if (!(e instanceof KanonRevocationError) || e.code !== 'credential_revoked') throw e
      const reason = `${e.code}: ${e.message}`
      agentContext.config.logger.warn(`kanon: proof exchange ${options.proofRecord.id} refused, ${reason}`)
      // Credo's dispatcher sends error.problemReport on the connection. Fixed text, the holder error can name a wallet record id.
      const problemReport = new DidCommPresentationV2ProblemReportMessage({
        description: { en: 'the credential for this proof request is revoked', code: DidCommPresentationProblemReportReason.Abandoned },
      })
      refusals.set(e, { proofRecord: options.proofRecord, reason })
      throw Object.assign(e, { problemReport })
    }
  }
}
