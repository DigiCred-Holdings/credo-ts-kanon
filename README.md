# credo-ts-kanon

Credo-ts plugin for the **kanon AnonCreds VDR** — runs on any EVM chain (Hyperledger Besu, Ethereum, L2s, private rollups). Drops into Credo agents unmodified, no changes to `@credo-ts/anoncreds` or `anoncreds-rs`.

The repo holds two parallel builds of the same plugin, one per Credo-ts major:

| Folder | Credo-ts | npm dist-tag | Latest version |
|---|---|---|---|
| [`packages/credo-5`](./packages/credo-5/) | `@credo-ts/core ^0.5.17` | `credo-5` | `0.5.x` |
| [`packages/credo-6`](./packages/credo-6/) | `@credo-ts/core ^0.6.1` | `credo-6` + `latest` | `0.6.x` |

Both publish under the same npm name: **`@ajna-inc/kanon`**. Pick the one that matches the Credo-ts version the host agent is built against.

## Install

For Credo-ts 0.5.x agents:
```bash
pnpm add @ajna-inc/kanon@^0.5 ethers
```

For Credo-ts 0.6.x agents:
```bash
pnpm add @ajna-inc/kanon@^0.6 ethers
```

`@ajna-inc/kanon-sdk` is pulled in transitively from npm.

## What ships

Both packages expose the same surface:

- `did:kanon` registrar + resolver
- `KanonAnonCredsRegistry` — AnonCreds VDR backed by the kanon contracts
- Wrapped `AnonCredsVerifierService` — after `verifyProof` succeeds, ANDs an on-chain `AnonCredsStatusRegistry.isRevoked(credDefId, credIdHash)` check
- `KanonIssuanceTracker` — subscribes to credential-state-changed events and writes an on-chain issuance record when issuance finalises
- Chore-hiding helpers — `buildKanonSchema`, `buildKanonCredentialAttributes`, `buildKanonProofRequest` so schema authors and verifier authors never type `kanonCredId` by hand

## What differs between credo-5 and credo-6

Only the credo-ts-version-specific API translations:

| File | Difference |
|---|---|
| `KanonAnonCredsRegistry.ts` | `GenericRecordsApi` import path (0.6 added the public re-export) |
| `KanonIssuanceTracker.ts` | `CredentialStateChangedEvent` from `@credo-ts/core` → `DidCommCredentialStateChangedEvent` from `@credo-ts/didcomm` (0.6 split didcomm into its own module) |
| `KanonDidRegistrar.ts` | `agentContext.wallet.createKey({ keyType: Ed25519 })` → `Kms.KeyManagementApi.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })` + `keys: [{ kmsKeyId, didDocumentRelativeKeyId }]` on `DidRecord` (0.6 KMS migration) |
| `KanonDidResolver.ts` | `new DidDocumentService({...})` → plain object (type shape changed in 0.6) |

Source files outside those four are byte-identical between the two builds. Updates that aren't credo-version-specific land in both packages.

## Usage

Identical for both:

```ts
import { Agent, DidsModule } from '@credo-ts/core'
import { AnonCredsModule } from '@credo-ts/anoncreds'
import {
  KanonModule,
  KanonAnonCredsRegistry,
  KanonDidRegistrar,
  KanonDidResolver,
  buildKanonSchema,
} from '@ajna-inc/kanon'

const agent = new Agent({
  config: { /* … */ },
  modules: {
    anoncreds: new AnonCredsModule({
      registries: [new KanonAnonCredsRegistry()],
    }),
    dids: new DidsModule({
      registrars: [new KanonDidRegistrar()],
      resolvers: [new KanonDidResolver()],
    }),
    // KanonModule MUST come AFTER AnonCredsModule so the
    // AnonCredsVerifierService override (on-chain status check) wins.
    kanon: new KanonModule({
      rpcUrl: process.env.KANON_RPC_URL!,
      privateKey: process.env.KANON_PRIVATE_KEY!,
      addressBook: process.env.KANON_ADDRESS_BOOK,        // single contract for all 7 registries
      issuerOrgId: process.env.KANON_ISSUER_ORG_ID!,      // 0x<64 hex> bytes32
    }),
  },
})

// 1. Mint the issuer DID (once per org).
const { didState } = await agent.dids.create({
  method: 'kanon',
  scope: 'org',
  orgId: process.env.KANON_ISSUER_ORG_ID!,
})
const issuerDid = didState.did!

// 2. Register a schema on the kanon VDR.
await agent.modules.anoncreds.registerSchema({
  schema: buildKanonSchema({
    name: 'DriverLicense',
    version: '1.0',
    attrNames: ['fullName', 'dateOfBirth', 'licenseNumber'],
    issuerId: issuerDid,
  }),
  options: { supportRevocation: false },
})
```

## Build

```bash
# credo-5 build (tsc)
cd packages/credo-5
pnpm install
pnpm run build

# credo-6 build (tsdown)
cd packages/credo-6
pnpm install
pnpm run build
```

## Related repos

- Contracts: [`contracts`](https://github.com/didkanon/contracts)
- TypeScript SDK: [`sdk`](https://github.com/didkanon/sdk) — published as `@ajna-inc/kanon-sdk`
- ACA-Py plugin: [`aca-py-did-kanon`](https://github.com/didkanon/aca-py-did-kanon)

## License

Apache-2.0. See `LICENSE`.
