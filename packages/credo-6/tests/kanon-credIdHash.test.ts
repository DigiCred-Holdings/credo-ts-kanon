import { keccak256, toUtf8Bytes } from 'ethers'

import { KANON_CRED_ID_ATTRIBUTE, kanonCredIdHash } from '../src/anoncreds/utils/credIdHash'

describe('kanonCredIdHash', () => {
  it('returns keccak256 of the utf-8 bytes of the credId', () => {
    const credId = '550e8400-e29b-41d4-a716-446655440000'
    expect(kanonCredIdHash(credId)).toEqual(keccak256(toUtf8Bytes(credId)))
  })

  it('is deterministic for the same input', () => {
    const credId = 'kanon-test-id'
    expect(kanonCredIdHash(credId)).toEqual(kanonCredIdHash(credId))
  })

  it('produces different digests for different credIds', () => {
    expect(kanonCredIdHash('a')).not.toEqual(kanonCredIdHash('b'))
  })

  it('throws on empty input', () => {
    expect(() => kanonCredIdHash('')).toThrow(/non-empty string/)
  })

  it('throws on non-string input', () => {
    // biome-ignore lint/suspicious/noExplicitAny: intentional bad input
    expect(() => kanonCredIdHash(undefined as any)).toThrow(/non-empty string/)
  })

  it('exposes the canonical attribute name', () => {
    expect(KANON_CRED_ID_ATTRIBUTE).toEqual('kanonCredId')
  })
})
