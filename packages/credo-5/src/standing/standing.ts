import type { CredDefAuthorizationWithVdr, KanonReadResult, KanonStatus, OrgCapabilities } from '@ajna-inc/kanon-sdk/v2'
import type { BaseEvent } from '@credo-ts/core'

import { KanonV2Error, isKanonReadError, parseObjectId } from '@ajna-inc/kanon-sdk/v2'

export enum KanonEventTypes {
  KanonIssuerNotAllowed = 'KanonIssuerNotAllowed',
}

export interface KanonIssuerStanding {
  credentialDefinitionId: string
  issuerId: string
  /**
   * True only when the org is APPROVED with canIssue, its DID and the cred def are APPROVED, the VDR is active and
   * VER-001 authorizes the cred def (schema and schema owner org trusted).
   */
  allowedToIssue: boolean
  reasons: string[]
  orgStatus?: KanonStatus
  canIssue?: boolean
  didStatus?: KanonStatus
  credDefStatus?: KanonStatus
  vdrActive?: boolean
  schemaStatus?: KanonStatus
  schemaOwnerOrgStatus?: KanonStatus
  checkedAt: string
}

export interface KanonIssuerNotAllowedEvent extends BaseEvent {
  type: typeof KanonEventTypes.KanonIssuerNotAllowed
  payload: { credentialExchangeRecordId: string; standing: KanonIssuerStanding }
}

export interface KanonIssuerStandingReader {
  getCredDefAuthorization(credDefId: string): Promise<KanonReadResult<CredDefAuthorizationWithVdr>>
  getOrgCapabilities(did: string): Promise<KanonReadResult<OrgCapabilities>>
}

export function isKanonCredDefId(id: string): boolean {
  return parseObjectId(id)?.type === 'CLAIM_DEF'
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** Read failures land in `reasons` and leave `allowedToIssue` false. Only a malformed id throws. */
export async function readIssuerStanding(
  reader: () => Promise<KanonIssuerStandingReader>,
  credentialDefinitionId: string
): Promise<KanonIssuerStanding> {
  const parsed = parseObjectId(credentialDefinitionId)
  if (parsed === null || parsed.type !== 'CLAIM_DEF') {
    throw new KanonV2Error('invalidId', `not a did:kanon CLAIM_DEF id: ${credentialDefinitionId}`)
  }
  const standing: KanonIssuerStanding = {
    credentialDefinitionId,
    issuerId: parsed.did,
    allowedToIssue: false,
    reasons: [],
    checkedAt: new Date().toISOString(),
  }
  const reasons = standing.reasons
  try {
    const client = await reader()
    const [auth, caps] = await Promise.all([
      client.getCredDefAuthorization(credentialDefinitionId),
      client.getOrgCapabilities(parsed.did),
    ])
    if (isKanonReadError(auth)) {
      reasons.push(`cred def authorization could not be read (${auth.error}): ${auth.message}`)
    } else {
      standing.orgStatus = auth.issuerOrg
      standing.didStatus = auth.did
      standing.credDefStatus = auth.credDef
      standing.vdrActive = auth.vdrActive
      standing.schemaStatus = auth.schema
      standing.schemaOwnerOrgStatus = auth.schemaOwnerOrg
      if (!auth.vdrActive) reasons.push(`VDR ${parsed.vdr} is not active`)
      if (auth.issuerOrg !== 'APPROVED') reasons.push(`issuer org is ${auth.issuerOrg}`)
      if (auth.did !== 'APPROVED') reasons.push(`issuer DID is ${auth.did}`)
      if (auth.credDef !== 'APPROVED') reasons.push(`cred def is ${auth.credDef}`)
      if (!auth.authorized) reasons.push(`cred def is not authorized for VER-001 (schema ${auth.schema}, schemaOwnerOrg ${auth.schemaOwnerOrg})`)
    }
    if (isKanonReadError(caps)) {
      reasons.push(`issuer org capabilities could not be read (${caps.error}): ${caps.message}`)
    } else {
      standing.canIssue = caps.canIssue
      if (!caps.canIssue) reasons.push('issuer org does not have canIssue')
    }
  } catch (e) {
    reasons.push(`chain read failed: ${message(e)}`)
  }
  standing.allowedToIssue = reasons.length === 0
  return standing
}
