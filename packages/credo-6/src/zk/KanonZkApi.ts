import type { AgentContext } from '@credo-ts/core'
import type { KanonZkProofWire } from '@ajna-inc/kanon-sdk'

import {
  attrValueToFelt,
  BN254_SCALAR_FIELD,
  decodeKanonZkProofAttr,
  encodeAttributesCanonical,
  encodeKanonZkProofAttr,
  encodeZkSignature,
  KANON_CRED_ID_ATTRIBUTE,
  KANON_ZK_PROOF_ATTRIBUTE,
  KANON_ZK_SIG_ATTRIBUTE,
  kanonCredIdHash,
  computeZkLeaf,
  signZkLeaf,
} from '@ajna-inc/kanon-sdk'
import { injectable } from '@credo-ts/core'
import { ethers, randomBytes, hexlify } from 'ethers'

import { KanonClientService } from '../ledger'

import { KanonZkService, padAttrsToCircuit } from './KanonZkService'
import { KanonZkIssuerKeyService } from './KanonZkIssuerKeyService'

/**
 * Result of `provisionCredDef`. Hand `(ax, ay)` straight to
 * `registerCredentialDefinition` in the same flow — the contract requires the
 * BabyJubjub key inline at registration time.
 */
export interface KanonZkProvisionResult {
  ax: bigint
  ay: bigint
}

/**
 * Result of `prepareModeBCredential`. The caller MUST set every entry of
 * `attributes` as a credential attribute (so the AnonCreds CL signature covers
 * everything, including the kanon-reserved ones) before kicking off
 * issuance. `kanonCredId` is also returned separately so revocation paths can
 * key off it directly.
 */
export interface KanonZkCredentialPrep {
  /** The full attribute set the issuer should send in the credential. */
  attributes: Record<string, string>
  /** Convenience — the kanonCredId value, already present in `attributes`. */
  kanonCredId: string
  /** Convenience — the kanonZkSig value, already present in `attributes`. */
  kanonZkSig: string
}

/**
 * Result of `prepareModeBPresentation`. `selfAttestedAttributes` is what the
 * caller merges into the AnonCreds presentation response so Mode B rides on
 * standard AnonCreds.
 */
export interface KanonZkPresentationPrep {
  selfAttestedAttributes: Record<string, string>
}

/**
 * Mode B application-facing surface. Wired on `agent.modules.kanon.api.zk`.
 *
 * The methods here intentionally do NOT monkey-patch credo's AnonCreds
 * pipeline. Instead they expose the discrete steps a Mode B credDef needs at
 * three points in its lifecycle:
 *
 *   - **provisionCredDef** — before registering a Mode B credDef. Generates
 *     and persists the issuer BabyJubjub key, returns `(ax, ay)` for the
 *     caller to pass to `registerCredentialDefinition`.
 *   - **prepareModeBCredential** — at issuance time. Generates a fresh
 *     `kanonCredId`, computes the tagged leaf, signs it with the issuer key,
 *     and returns the attribute set the caller plugs into the AnonCreds offer.
 *   - **prepareModeBPresentation** — at holder presentation time. Builds the
 *     Groth16 proof from the credential's persisted sig + the current Merkle
 *     state, returns the `selfAttestedAttributes` blob the holder hands to
 *     credo's presentation flow.
 *   - **verifyModeBPresentation** — at verifier side. Pulls the proof out of
 *     the incoming `selfAttestedAttributes`, submits to the on-chain
 *     `MerkleStateRegistry.verifyZKMembership`.
 *
 * The introspection helpers (`getActiveLeaves`, `supportsZk`, `resync`) stay
 * unchanged.
 */
@injectable()
export class KanonZkApi {
  public constructor(
    private readonly zkService: KanonZkService,
    private readonly issuerKeyService: KanonZkIssuerKeyService,
    private readonly clientService: KanonClientService,
    private readonly agentContext: AgentContext
  ) {}

  // ─────────────────────────────────────────────────────────────────────
  // Introspection
  // ─────────────────────────────────────────────────────────────────────

  /**
   * Read-only snapshot of the active leaf set for a credDef. Useful for
   * dashboards / debug. Triggers a lazy reconstruct on first call after
   * restart (one chain scan per credDef per process).
   */
  public async getActiveLeaves(credDefId: string): Promise<{ keccak: string[]; poseidon: string[] }> {
    const cp = await this.zkService.getCheckpoint(this.agentContext, credDefId)
    return cp.active
  }

  /** True iff the credDef opted in to `TIER_ZK_SNARK` at registration. */
  public async supportsZk(credDefId: string): Promise<boolean> {
    return this.clientService.client.credDefSupportsZk(credDefId)
  }

  /**
   * Force-refresh the local state by dropping the in-process cache and
   * re-running `reconstructFromChain`. Use after an out-of-band write
   * (e.g. another agent published a `batchUpdate`) when you need this
   * agent's view to catch up before the next event tick.
   */
  public async resync(credDefId: string): Promise<void> {
    this.zkService.invalidate(credDefId)
    await this.zkService.getOrInit(this.agentContext, credDefId)
  }

  // ─────────────────────────────────────────────────────────────────────
  // Lifecycle hooks
  // ─────────────────────────────────────────────────────────────────────

  /**
   * Provision a Tier-2 BabyJubjub keypair for `credDefId`. Idempotent: if a
   * key has already been persisted for this credDef the existing one is
   * returned without re-publishing.
   *
   * Call this BEFORE `registerCredentialDefinition` and pass the returned
   * `(ax, ay)` straight through — the contract requires the key inline.
   */
  public async provisionCredDef(credDefId: string): Promise<KanonZkProvisionResult> {
    const key = await this.issuerKeyService.provision(this.agentContext, credDefId)
    return { ax: key.publicKey.Ax, ay: key.publicKey.Ay }
  }

  /**
   * Build the credential attribute set for a Mode B issuance.
   *
   * Inputs:
   *   - `credDefId`         — on-chain credDef bytes32
   *   - `domainAttributes`  — `name → value` map of the schema's domain attrs
   *                           (everything EXCEPT `kanonCredId` and `kanonZkSig`,
   *                           which are reserved and injected here).
   *
   * Returns the full attribute set the caller plugs into the AnonCreds offer
   * — every value is a string, ordered by AnonCreds' insertion semantics
   * (domain attrs first, then `kanonCredId`, then `kanonZkSig`).
   *
   * The BabyJubjub signature is computed over the SAME tagged leaf the
   * `non_revocation.circom` circuit and the `KanonZkService.addIssued` publish
   * step recompute. The CL signature then covers `kanonZkSig` as a regular
   * attribute, giving the "AnonCreds signs over everything" property.
   */
  public async prepareModeBCredential(params: {
    credDefId: string
    domainAttributes: Record<string, string>
  }): Promise<KanonZkCredentialPrep> {
    const { credDefId, domainAttributes } = params
    if (
      KANON_CRED_ID_ATTRIBUTE in domainAttributes ||
      KANON_ZK_SIG_ATTRIBUTE in domainAttributes
    ) {
      throw new Error(
        `kanon-zk: domain attrs must not include the reserved attribute names ${KANON_CRED_ID_ATTRIBUTE} / ${KANON_ZK_SIG_ATTRIBUTE}; the SDK injects them.`
      )
    }
    // 32-byte UUID-ish credId. utf-8 hex string; matches the Mode A convention
    // (`kanonCredIdHash(credId)` runs keccak over the utf-8). Hex avoids
    // ambiguity for any downstream string-shaped storage.
    const credIdBytes = randomBytes(32)
    const kanonCredId = hexlify(credIdBytes) // 0x + 64 hex chars

    // Felt encode the inputs the same way the circuit and the on-chain
    // registry will (mod p over the canonical bytes32 hash).
    const credDefFelt = BigInt(credDefId) % BN254_SCALAR_FIELD
    const credIdFelt = BigInt(kanonCredIdHash(kanonCredId)) % BN254_SCALAR_FIELD

    // Domain attributes — felt-encoded in CANONICAL alphabetical order so
    // the issuance tracker and the holder-side wrapper, neither of which
    // can rely on `domainAttributes`' insertion order surviving
    // serialization, reproduce the same leaf from the same value map.
    // SDK-reserved names (`kanonCredId`, `kanonZkSig`, …) are excluded
    // automatically — see `encodeAttributesCanonical`.
    const domainAttrFelts = encodeAttributesCanonical(domainAttributes)
    const paddedAttrs = padAttrsToCircuit(domainAttrFelts)

    // Tagged leaf + BabyJubjub signature. We use `withPrivateKey` so the
    // hex form of the BJJ privkey is in scope ONLY for the signZkLeaf call
    // — `KanonZkIssuerKeyService` re-loads from the wallet, runs the
    // callback, and best-effort drops the reference on return.
    const leaf = await computeZkLeaf(credDefFelt, credIdFelt, paddedAttrs)
    const sig = await this.issuerKeyService.withPrivateKey(
      this.agentContext,
      credDefId,
      async (issuerKey) => signZkLeaf(issuerKey.privateKeyHex, leaf)
    )
    const kanonZkSig = encodeZkSignature(sig)

    // Final attribute set. Order: domain attrs in insertion order, then the
    // two reserved kanon ones. The schema MUST list attrNames in this exact
    // order — Mode B credDefs are documented to do so.
    const attributes: Record<string, string> = { ...domainAttributes }
    attributes[KANON_CRED_ID_ATTRIBUTE] = kanonCredId
    attributes[KANON_ZK_SIG_ATTRIBUTE] = kanonZkSig

    return { attributes, kanonCredId, kanonZkSig }
  }

  /**
   * Build a Mode B SNARK proof and package it as a self-attested attribute the
   * holder hands to credo's standard presentation flow.
   *
   * The holder must supply:
   *   - `credDefId`                  the on-chain credDef bytes32
   *   - `kanonCredId`                the value of the `kanonCredId` attribute
   *                                  on the credential being presented
   *   - `kanonZkSig`                 the value of the `kanonZkSig` attribute
   *                                  on the credential — the BJJ signature
   *                                  the issuer produced at issuance time
   *   - `domainAttributeValues`      the credential's domain attributes,
   *                                  IN THE SAME ORDER as at issuance, so the
   *                                  Merkle inclusion proof verifies
   *   - `disclosedDomainIndex`       which domain attr to selectively disclose
   *   - `merklePath`                 `{ pathElements, pathIndices }` from the
   *                                  current published Mode B Poseidon tree
   *                                  — the caller is responsible for getting
   *                                  this from an indexer or by replaying the
   *                                  on-chain events
   *   - `root`                       the published Poseidon root the path
   *                                  recovers to (must be within the recent
   *                                  window or the verifier rejects)
   *   - `challenge`                  the verifier-supplied nonce (typically
   *                                  the AnonCreds presentation-request nonce)
   *   - `wasmPath` / `zkeyPath`      paths to the snarkjs artifacts (defaults
   *                                  resolve from the SDK build)
   *
   * Returns `{ selfAttestedAttributes: { kanonZkProof: <base64> } }` — merge
   * into the holder's presentation response.
   */
  public async prepareModeBPresentation(params: {
    credDefId: string
    kanonCredId: string
    kanonZkSig: string
    domainAttributeValues: string[]
    disclosedDomainIndex: number
    merklePath: { pathElements: bigint[]; pathIndices: number[] }
    root: bigint
    challenge: bigint
    wasmPath?: string
    zkeyPath?: string
  }): Promise<KanonZkPresentationPrep> {
    const sdk = await import('@ajna-inc/kanon-sdk')
    const {
      credDefId,
      kanonCredId,
      kanonZkSig,
      domainAttributeValues,
      disclosedDomainIndex,
      merklePath,
      root,
      challenge,
    } = params

    // Felt-encode the same inputs the issuer used.
    const credDefFelt = BigInt(credDefId) % BN254_SCALAR_FIELD
    const credIdFelt = BigInt(kanonCredIdHash(kanonCredId)) % BN254_SCALAR_FIELD
    const domainFelts = domainAttributeValues.map((v) => attrValueToFelt(v))
    const paddedAttrs = padAttrsToCircuit(domainFelts)

    // Lookup the issuer's pubkey from on-chain so we hand the circuit the
    // SAME Ax/Ay the verifier will compare against `getIssuerZkPubKey`.
    // Cast through unknown — the typechain ABI in the SDK might not yet
    // include the new view depending on regenerate-on-publish cadence.
    const credDefRegistry = this.clientService.contracts.credDefRegistry as unknown as {
      getIssuerZkPubKey: (credDefId: string) => Promise<{ ax: bigint; ay: bigint; set: boolean }>
    }
    const onChainKey = await credDefRegistry.getIssuerZkPubKey(credDefId)
    if (!onChainKey.set) {
      throw new Error(
        `kanon-zk: credDef ${credDefId} has no Tier 2 key published; Mode B presentation is not supported for this credDef`
      )
    }

    // The decoded signature is what the prover would otherwise have to
    // reconstruct from the issuer's signing — we reuse the one already on the
    // credential.
    const sig = sdk.decodeZkSignature(kanonZkSig)

    await sdk.zk.initPoseidon()

    // Wire the snarkjs witness inputs in the layout the compiled circuit expects.
    const input = {
      root: root.toString(),
      credDefId: credDefFelt.toString(),
      challenge: challenge.toString(),
      issuerAx: BigInt(onChainKey.ax).toString(),
      issuerAy: BigInt(onChainKey.ay).toString(),
      disclosedIndex: [disclosedDomainIndex.toString()],
      disclosedValue: [paddedAttrs[disclosedDomainIndex].toString()],
      credId: credIdFelt.toString(),
      attributes: paddedAttrs.map((a: bigint) => a.toString()),
      pathElements: merklePath.pathElements.map((p: bigint) => p.toString()),
      pathIndices: merklePath.pathIndices.map((p: number) => p.toString()),
      sigS: sig.S.toString(),
      sigR8x: sig.R8x.toString(),
      sigR8y: sig.R8y.toString(),
    }

    // snarkjs is an optional dep — dynamic require so the credo package
    // doesn't pay the cost on Mode A-only deployments. The package ships
    // no type declarations, so we describe only the surface we use and
    // route the import through a string variable to avoid TS module
    // resolution at compile time.
    type SnarkjsModule = {
      groth16: {
        fullProve: (
          input: unknown,
          wasmPath: string,
          zkeyPath: string
        ) => Promise<{ proof: unknown; publicSignals: string[] }>
        exportSolidityCallData: (proof: unknown, publicSignals: string[]) => Promise<string>
      }
    }
    const snarkjsModuleName = 'snarkjs'
    const snarkjs = (await import(snarkjsModuleName)) as unknown as SnarkjsModule

    const wasmPath = params.wasmPath ?? defaultWasmPath()
    const zkeyPath = params.zkeyPath ?? defaultZkeyPath()
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasmPath, zkeyPath)

    const calldata = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals)
    const [a, b, c] = JSON.parse('[' + calldata + ']') as [
      [string, string],
      [[string, string], [string, string]],
      [string, string],
      string[],
    ]
    const proofBytes = ethers.AbiCoder.defaultAbiCoder().encode(
      ['uint256[2]', 'uint256[2][2]', 'uint256[2]'],
      [a, b, c]
    )
    const toBytes32 = (v: string) => '0x' + BigInt(v).toString(16).padStart(64, '0')
    const wire: KanonZkProofWire = {
      proofBytes,
      publicSignals: publicSignals.map(toBytes32),
    }
    const encoded = encodeKanonZkProofAttr(wire)

    return {
      selfAttestedAttributes: { [KANON_ZK_PROOF_ATTRIBUTE]: encoded },
    }
  }

  /**
   * Validate a Mode B SNARK proof from an incoming presentation.
   *
   * `selfAttestedAttributes` is the map the verifier already has from the
   * AnonCreds presentation. The function:
   *   1. Looks for `kanonZkProof`.
   *   2. Decodes it back into `(proofBytes, publicSignals)`.
   *   3. Submits to the on-chain `MerkleStateRegistry.verifyZKMembership` —
   *      which checks recent root, credDefId binding, issuer-key binding,
   *      AND runs the Groth16 verifier all in one call.
   *
   * Returns `true` iff the on-chain check passes. The caller decides what to
   * do on `false` — typically reject the presentation as a whole.
   */
  public async verifyModeBPresentation(params: {
    credDefId: string
    selfAttestedAttributes: Record<string, string>
  }): Promise<boolean> {
    const { credDefId, selfAttestedAttributes } = params
    const encoded = selfAttestedAttributes[KANON_ZK_PROOF_ATTRIBUTE]
    if (typeof encoded !== 'string' || encoded.length === 0) return false
    let wire: KanonZkProofWire
    try {
      wire = decodeKanonZkProofAttr(encoded)
    } catch {
      return false
    }

    const merkleStateRegistry = this.clientService.contracts.merkleStateRegistry as unknown as {
      verifyZKMembership: (
        credDefId: string,
        proof: string,
        publicSignals: string[]
      ) => Promise<boolean>
    }
    try {
      return await merkleStateRegistry.verifyZKMembership(
        credDefId,
        wire.proofBytes,
        wire.publicSignals
      )
    } catch {
      // Custom errors / revert reasons surface as exceptions on the ethers
      // call — treat any failure as "rejected" rather than propagating, so
      // verifier code can simply branch on the boolean.
      return false
    }
  }
}

/**
 * Default snarkjs artifact paths. The credo-ts plugin is shipped without
 * embedding the 12MB zkey, so by default we resolve relative to the kanon
 * SDK's checked-in `circom/build/` (works for the monorepo development
 * setup). Production deployments override via the call-site `wasmPath` /
 * `zkeyPath` params or set `KANON_ZK_WASM` / `KANON_ZK_ZKEY` env vars.
 */
function defaultWasmPath(): string {
  if (process.env.KANON_ZK_WASM) return process.env.KANON_ZK_WASM
  throw new Error(
    'kanon-zk: snarkjs wasm path not configured. Set KANON_ZK_WASM or pass wasmPath/zkeyPath to prepareModeBPresentation.'
  )
}

function defaultZkeyPath(): string {
  if (process.env.KANON_ZK_ZKEY) return process.env.KANON_ZK_ZKEY
  throw new Error(
    'kanon-zk: snarkjs zkey path not configured. Set KANON_ZK_ZKEY or pass wasmPath/zkeyPath to prepareModeBPresentation.'
  )
}
