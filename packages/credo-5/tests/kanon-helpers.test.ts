import {
  buildKanonCredentialAttributes,
  buildKanonProofRequest,
  buildKanonSchema,
} from '../src/anoncreds/helpers'
import { KANON_CRED_ID_ATTRIBUTE } from '../src/anoncreds/utils/credIdHash'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

describe('buildKanonSchema', () => {
  const baseInput = {
    name: 'TestSchema',
    version: '1.0',
    issuerId: 'did:kanon:test:0xabc',
    attrNames: ['firstName', 'lastName'],
  }

  it('prepends kanonCredId when missing', () => {
    const out = buildKanonSchema(baseInput)
    expect(out.attrNames[0]).toBe(KANON_CRED_ID_ATTRIBUTE)
    expect(out.attrNames).toEqual([KANON_CRED_ID_ATTRIBUTE, 'firstName', 'lastName'])
    // preserves all other fields
    expect(out.name).toBe(baseInput.name)
    expect(out.version).toBe(baseInput.version)
    expect(out.issuerId).toBe(baseInput.issuerId)
  })

  it('is idempotent: preserves order when kanonCredId already present', () => {
    const withCredId = {
      ...baseInput,
      attrNames: ['firstName', KANON_CRED_ID_ATTRIBUTE, 'lastName'],
    }
    const out = buildKanonSchema(withCredId)
    expect(out.attrNames).toEqual(['firstName', KANON_CRED_ID_ATTRIBUTE, 'lastName'])
  })

  it('does not mutate the input attrNames array', () => {
    const original = ['firstName', 'lastName']
    buildKanonSchema({ ...baseInput, attrNames: original })
    expect(original).toEqual(['firstName', 'lastName'])
  })

  it('throws when attrNames contains duplicate kanonCredId entries', () => {
    expect(() =>
      buildKanonSchema({
        ...baseInput,
        attrNames: [KANON_CRED_ID_ATTRIBUTE, 'firstName', KANON_CRED_ID_ATTRIBUTE],
      })
    ).toThrow(/duplicate/i)
  })
})

describe('buildKanonCredentialAttributes', () => {
  it('prepends a UUID-shaped credId when missing and returns it', () => {
    const result = buildKanonCredentialAttributes([
      { name: 'firstName', value: 'Alice' },
      { name: 'lastName', value: 'Smith' },
    ])

    expect(result.attributes[0].name).toBe(KANON_CRED_ID_ATTRIBUTE)
    expect(result.attributes[0].value).toMatch(UUID_RE)
    expect(result.credId).toBe(result.attributes[0].value)
    expect(result.attributes.slice(1)).toEqual([
      { name: 'firstName', value: 'Alice' },
      { name: 'lastName', value: 'Smith' },
    ])
  })

  it('is idempotent: reuses existing kanonCredId value', () => {
    const existing = 'fixed-id-1234'
    const result = buildKanonCredentialAttributes([
      { name: 'firstName', value: 'Alice' },
      { name: KANON_CRED_ID_ATTRIBUTE, value: existing },
    ])
    expect(result.credId).toBe(existing)
    expect(result.attributes).toEqual([
      { name: 'firstName', value: 'Alice' },
      { name: KANON_CRED_ID_ATTRIBUTE, value: existing },
    ])
  })

  it('does not mutate the input array', () => {
    const input = [{ name: 'firstName', value: 'Alice' }]
    buildKanonCredentialAttributes(input)
    expect(input).toEqual([{ name: 'firstName', value: 'Alice' }])
  })

  it('throws when existing kanonCredId entry has an empty value', () => {
    expect(() =>
      buildKanonCredentialAttributes([{ name: KANON_CRED_ID_ATTRIBUTE, value: '' }])
    ).toThrow(/non-empty/i)
  })
})

describe('buildKanonProofRequest', () => {
  const baseRequest = {
    name: 'test-proof',
    version: '1.0',
    requested_attributes: {
      attr_age: { name: 'age', restrictions: [{ cred_def_id: 'some:cred:def' }] },
    },
    requested_predicates: {},
  }

  it('adds a kanon_<credDefId>_credId revealed entry per credDefId', () => {
    const credDefIds = ['did:kanon:test:0xaaa/resources/abc', 'did:kanon:test:0xbbb/resources/def']
    const out = buildKanonProofRequest({ proofRequest: baseRequest, kanonCredDefIds: credDefIds })

    for (const credDefId of credDefIds) {
      const referent = `kanon_${credDefId}_credId`
      expect(out.requested_attributes[referent]).toEqual({
        name: KANON_CRED_ID_ATTRIBUTE,
        restrictions: [{ cred_def_id: credDefId }],
      })
    }

    // pre-existing attribute is preserved
    expect(out.requested_attributes.attr_age).toEqual(baseRequest.requested_attributes.attr_age)
  })

  it('is idempotent: calling twice produces the same shape', () => {
    const credDefIds = ['did:kanon:test:0xaaa/resources/abc']
    const once = buildKanonProofRequest({ proofRequest: baseRequest, kanonCredDefIds: credDefIds })
    const twice = buildKanonProofRequest({ proofRequest: once, kanonCredDefIds: credDefIds })
    expect(twice).toEqual(once)
  })

  it('does not mutate the input proof request', () => {
    const input = JSON.parse(JSON.stringify(baseRequest))
    buildKanonProofRequest({ proofRequest: input, kanonCredDefIds: ['did:kanon:test:0xccc/resources/xyz'] })
    expect(input).toEqual(baseRequest)
  })

  it('throws when a credDefId entry is not a non-empty string', () => {
    expect(() =>
      buildKanonProofRequest({ proofRequest: baseRequest, kanonCredDefIds: [''] })
    ).toThrow(/non-empty string/i)
  })
})
