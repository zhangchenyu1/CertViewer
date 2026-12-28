import assert from 'node:assert/strict'
import test from 'node:test'
import { comparePair, preferredPair, digestText, displayTime } from '../src/stamp.ts'

const base = {
  hash: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  algorithm: 'SHA256', nonce: '10000000000000000000001', policy: '1.2.3', certificateIds: ['cert'],
}
const query = { ...base, kind: 'request', fingerprintSha256: 'request', certReq: true }
const issued = { ...base, kind: 'response', fingerprintSha256: 'response' }

test('保留高精度时间、跨日时区和 Base64 大小写', () => {
  assert.equal(displayTime('2026-12-28T16:00:01.000123Z', false), '2026-12-29 00:00:01.000123')
  assert.equal(digestText(query.hash, true), 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=')
})

test('相同摘要按高精度随机数区分，不自动认定多份无随机数的申请', () => {
  const other = { ...query, nonce: '10000000000000000000002', fingerprintSha256: 'other' }
  assert.equal(preferredPair(issued, [other, query]), 'request')
  assert.equal(preferredPair({ ...issued, nonce: null }, [{ ...query, nonce: null }, { ...other, nonce: null }]), '')
  assert.equal(comparePair(query, issued).every(c => c.status === 'pass'), true)
  assert.deepEqual(comparePair(other, issued).filter(c => c.status === 'fail').map(c => c.name), ['随机数'])
  const changed = { ...issued, hash: '00', algorithm: 'SM3', nonce: null, policy: null, certificateIds: [] }
  assert.equal(comparePair(query, changed).filter(c => c.status === 'fail').length, 5)
})
