import type { KanonCredentialRevocationStatus } from './revocation/KanonRevocationSyncService'

import { AgentContext, inject, injectable } from '@credo-ts/core'

import { KanonRevocationSyncService } from './revocation/KanonRevocationSyncService'
import { prepareKanonProofRequest } from './revocation/proofRequest'

export class KanonApi {
  public constructor(
    private readonly agentContext: AgentContext,
    private readonly sync: KanonRevocationSyncService
  ) {}

  public prepareProofRequest<T extends { requested_attributes?: Record<string, { name?: string; names?: string[]; restrictions?: unknown[] }> }>(
    request: T
  ): T {
    return prepareKanonProofRequest(request)
  }

  /** `activating`, `active`, `revoked` or `failed`, or null for a credential with no KNR-2 record. */
  public async revocationStatus(credentialId: string): Promise<KanonCredentialRevocationStatus | null> {
    return this.sync.status(this.agentContext, credentialId)
  }

  public async syncRevocation(credentialId?: string): Promise<KanonCredentialRevocationStatus[]> {
    if (credentialId === undefined) return this.sync.refreshAll(this.agentContext)
    const status = await this.sync.refresh(this.agentContext, credentialId)
    return status === null ? [] : [status]
  }
}

// Decorators applied by hand because this package compiles without experimentalDecorators.
inject(AgentContext)(KanonApi, undefined, 0)
inject(KanonRevocationSyncService)(KanonApi, undefined, 1)
injectable()(KanonApi)
