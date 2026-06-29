import { KanonModule } from '../src/KanonModule'
import { KanonModuleConfig } from '../src/KanonModuleConfig'

describe('KanonModule', () => {
  it('constructs with a single-network config', () => {
    const module = new KanonModule({
      networks: [
        {
          network: 'besu',
          rpcUrl: 'http://localhost:8545',
          privateKey: '0x'.padEnd(66, '0'),
        },
      ],
    })

    expect(module.config).toBeInstanceOf(KanonModuleConfig)
    expect(module.config.networks).toHaveLength(1)
    expect(module.config.networks[0].network).toEqual('besu')
    expect(module.config.anonCredsStatusRegistryAddress).toBeUndefined()
  })

  it('surfaces the AnonCredsStatusRegistry address through config', () => {
    const address = '0x0000000000000000000000000000000000000123'
    const module = new KanonModule({
      networks: [
        {
          network: 'besu',
          privateKey: '0x'.padEnd(66, '0'),
        },
      ],
      anonCredsStatusRegistryAddress: address,
    })

    expect(module.config.anonCredsStatusRegistryAddress).toEqual(address)
  })

  it('exposes KanonApi as the module API', () => {
    const module = new KanonModule({
      networks: [{ network: 'besu', privateKey: '0x'.padEnd(66, '0') }],
    })
    // The Module#api field carries the API class so the agent can construct it
    // per-context. We assert it is a class (constructor function).
    expect(typeof module.api).toBe('function')
  })
})
