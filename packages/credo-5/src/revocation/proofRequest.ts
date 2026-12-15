import { KanonRevocationError, NONREV_REFERENT, parseDid } from '@ajna-inc/kanon-sdk/v2'

export interface RequestedAttributeLike {
  name?: string
  names?: string[]
  restrictions?: unknown[]
}

export type RequestedAttributesLike = Record<string, RequestedAttributeLike>

export const NO_REVOCABLE_CREDENTIALS = 'none'
export const PENDING_NONREV_VALUE = 'pending'

const PAST_DATE_GRACE_SECONDS = 60
const SUB_PROOF_SECTIONS = ['revealed_attrs', 'revealed_attr_groups', 'unrevealed_attrs', 'predicates'] as const

interface DatedItem {
  restrictions?: unknown[]
  non_revoked?: { to?: number }
}

interface DatedProofRequest {
  requested_attributes?: Record<string, DatedItem>
  requested_predicates?: Record<string, DatedItem>
  non_revoked?: { to?: number }
}

interface DatedPresentation {
  identifiers: { cred_def_id: string }[]
  requested_proof: { [section in (typeof SUB_PROOF_SECTIONS)[number]]?: Record<string, { sub_proof_index: number }> }
}

function isExactNonRevReferent(attribute: RequestedAttributeLike | undefined): boolean {
  return (
    attribute !== undefined &&
    attribute.name === NONREV_REFERENT &&
    attribute.names === undefined &&
    (attribute.restrictions === undefined || attribute.restrictions.length === 0)
  )
}

/**
 * True when the request carries `kanon_nonrev` as `{ name: "kanon_nonrev" }` with no restrictions. Throws when
 * `kanon_nonrev` shows up in any other shape or under another referent, so the value never goes anywhere else.
 */
export function hasNonRevReferent(requested: RequestedAttributesLike): boolean {
  for (const [referent, attribute] of Object.entries(requested)) {
    const named = attribute.name === NONREV_REFERENT || (attribute.names ?? []).includes(NONREV_REFERENT)
    if (referent === NONREV_REFERENT ? !isExactNonRevReferent(attribute) : named) {
      throw new KanonRevocationError(
        'invalidRequest',
        `kanon_nonrev must be requested only as requested_attributes.kanon_nonrev = { name: "kanon_nonrev" } with no restrictions (referent ${referent})`
      )
    }
  }
  return requested[NONREV_REFERENT] !== undefined
}

export function withNonRevReferent<T extends RequestedAttributesLike>(requested: T): T {
  if (hasNonRevReferent(requested)) return { ...requested }
  return { ...requested, [NONREV_REFERENT]: { name: NONREV_REFERENT } }
}

export function withoutNonRevReferent<T extends RequestedAttributesLike>(requested: T): T {
  hasNonRevReferent(requested)
  const { [NONREV_REFERENT]: _dropped, ...rest } = requested
  return rest as T
}

/** Adds the KNR-2 referent a Kanon verifier needs (REVOCATION.md section 7, proof requests). */
export function prepareKanonProofRequest<T extends { requested_attributes?: RequestedAttributesLike }>(request: T): T {
  refusePastDate(request)
  return { ...request, requested_attributes: withNonRevReferent(request.requested_attributes ?? {}) }
}

function namesKanon(item: DatedItem): boolean {
  return (item.restrictions ?? []).some((restriction) =>
    Object.entries(restriction as object).some(
      ([key, value]) => !key.startsWith('attr::') && typeof value === 'string' && parseDid(value.split('/')[0]) !== null
    )
  )
}

/** The `to` that applies to `item` when it is before the request. The item's own `non_revoked` wins. */
function pastDate(request: DatedProofRequest, item: DatedItem, requestedAt: Date): number | undefined {
  const to = (item.non_revoked ?? request.non_revoked)?.to
  return typeof to === 'number' && to < requestedAt.getTime() / 1000 - PAST_DATE_GRACE_SECONDS ? to : undefined
}

/** KNR-2 only proves "not revoked now", and AnonCreds ignores `non_revoked` for a did:kanon cred def. */
export function refusePastDate(request: DatedProofRequest, requestedAt: Date = new Date()): void {
  for (const section of ['requested_attributes', 'requested_predicates'] as const) {
    for (const [referent, item] of Object.entries(request[section] ?? {})) {
      const to = namesKanon(item) ? pastDate(request, item, requestedAt) : undefined
      if (to === undefined) continue
      throw new KanonRevocationError(
        'invalidRequest',
        `${section}.${referent} asks for non-revocation at a past date (non_revoked.to ${to}). did:kanon can only prove that a credential is not revoked now, so leave non_revoked out`
      )
    }
  }
}

/** Presented did:kanon cred defs the request asked about a past date for, whatever its restrictions named. */
export function pastDateCredDefs(request: DatedProofRequest, presentation: DatedPresentation, requestedAt: Date): string[] {
  const asked = (referent: string): boolean =>
    [request.requested_attributes?.[referent], request.requested_predicates?.[referent]].some(
      (item) => item !== undefined && pastDate(request, item, requestedAt) !== undefined
    )
  return presentation.identifiers
    .filter(
      (identifier, index) =>
        identifier.cred_def_id.startsWith('did:kanon:') &&
        SUB_PROOF_SECTIONS.some((section) =>
          Object.entries(presentation.requested_proof[section] ?? {}).some(([referent, item]) => item.sub_proof_index === index && asked(referent))
        )
    )
    .map((identifier) => identifier.cred_def_id)
}
