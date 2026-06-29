// AnonCreds
export {
  KanonAnonCredsRegistry,
  KanonWrappedAnonCredsVerifierService,
  OriginalAnonCredsVerifierServiceSymbol,
  KanonWrappedAnonCredsHolderService,
  OriginalAnonCredsHolderServiceSymbol,
  kanonZkProofReferent,
  KanonIssuanceTracker,
  KANON_CRED_ID_ATTRIBUTE,
  kanonCredIdHash,
  buildKanonSchema,
  buildKanonCredentialAttributes,
  buildKanonProofRequest,
  type BuildKanonSchemaInput,
  type BuildKanonCredentialAttributesResult,
  type BuildKanonProofRequestInput,
  type KanonCredentialAttribute,
  type KanonProofRequest,
} from './anoncreds'

// Dids
export {
  KanonDidRegistrar,
  type KanonDidCreateOptions,
  type KanonDidUpdateOptions,
  type KanonDidDeactivateOptions,
  type KanonDidServiceOptions,
} from './dids/KanonDidRegistrar'
export { KanonDidResolver } from './dids/KanonDidResolver'
export { validateSpecCompliantPayload, VerificationMethods, type SpecValidationResult } from './dids/didEtherUtils'

// Ledger / SDK client
export { KanonClientService } from './ledger'

// Mode B (Groth16 non-revocation)
export {
  KanonZkService,
  KanonZkApi,
  KanonZkIssuerKeyService,
  KanonZkPathService,
  padAttrsToCircuit,
  KANON_ZK_CIRCUIT_ATTRS,
  type KanonZkProvisionResult,
  type KanonZkCredentialPrep,
  type KanonZkPresentationPrep,
} from './zk'

// Identifiers
export {
  parsekanonDid,
  kanonDidRegex,
  kanonDidUrlRegex,
  kanonPrefixRegex,
  orgDid,
  userDid,
  type ParsedKanonDid,
} from './utils/identifiers'

// Module
export { KanonModule } from './KanonModule'
export {
  KanonModuleConfig,
  type KanonModuleConfigOptions,
  type KanonDeploymentInput,
  type KanonDeploymentAddresses,
} from './KanonModuleConfig'
export { KanonApi } from './KanonApi'
