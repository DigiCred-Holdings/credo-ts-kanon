import type { AnonCredsDidCommProofFormat, AnonCredsProofRequest, AnonCredsSelectedCredentials } from '@credo-ts/anoncreds'
import type { AgentContext } from '@credo-ts/core'
import type {
  DidCommFormatCreateRequestOptions,
  DidCommProofFormatAcceptProposalOptions,
  DidCommProofFormatAcceptRequestOptions,
  DidCommProofFormatAutoRespondProposalOptions,
  DidCommProofFormatAutoRespondRequestOptions,
  DidCommProofFormatCreateReturn,
  DidCommProofFormatGetCredentialsForRequestOptions,
  DidCommProofFormatGetCredentialsForRequestReturn,
  DidCommProofFormatSelectCredentialsForRequestOptions,
  DidCommProofFormatSelectCredentialsForRequestReturn,
} from '@credo-ts/didcomm'

import { NONREV_REFERENT } from '@ajna-inc/kanon-sdk/v2'
import { AnonCredsDidCommProofFormatService } from '@credo-ts/anoncreds'
import { JsonEncoder } from '@credo-ts/core'
import { DidCommAttachment, DidCommAttachmentData } from '@credo-ts/didcomm'

import { PENDING_NONREV_VALUE, hasNonRevReferent, withNonRevReferent, withoutNonRevReferent } from '../../revocation/proofRequest'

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
    return {
      ...created,
      attachment: rebuiltAttachment(created.attachment, { ...request, requested_attributes: withNonRevReferent(request.requested_attributes ?? {}) }),
    }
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

  public override async getCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatGetCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatGetCredentialsForRequestReturn<Format>> {
    return super.getCredentialsForRequest(agentContext, { ...options, requestAttachment: strippedAttachment(options.requestAttachment) })
  }

  public override async selectCredentialsForRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatSelectCredentialsForRequestOptions<Format>
  ): Promise<DidCommProofFormatSelectCredentialsForRequestReturn<Format>> {
    const selected = await super.selectCredentialsForRequest(agentContext, {
      ...options,
      requestAttachment: strippedAttachment(options.requestAttachment),
    })
    return withPendingNonRev(options.requestAttachment.getDataAsJson<AnonCredsProofRequest>(), selected)
  }

  public override async acceptRequest(
    agentContext: AgentContext,
    options: DidCommProofFormatAcceptRequestOptions<Format>
  ): Promise<DidCommProofFormatCreateReturn> {
    const request = options.requestAttachment.getDataAsJson<AnonCredsProofRequest>()
    const selected =
      options.proofFormats?.anoncreds ??
      (await this.selectCredentialsForRequest(agentContext, {
        proofRecord: options.proofRecord,
        requestAttachment: options.requestAttachment,
        proofFormats: { anoncreds: { filterByNonRevocationRequirements: true } },
      }))
    return super.acceptRequest(agentContext, { ...options, proofFormats: { anoncreds: withPendingNonRev(request, selected) } })
  }
}
