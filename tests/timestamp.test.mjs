import assert from 'node:assert/strict'
import test from 'node:test'
import { buildReport, stampId, comparePair, preferredPair, digestText, displayTime } from '../src/stamp.ts'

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

test('报告仅包含核验元数据，保留精确流水号和未确认项', () => {
  const stamp = {
    ...issued, serial: '20123456001234567890123456789101', derBase64: 'raw-data', signedDataOid: '1.2.156.10197.6.1.4.2.2',
  }
  const state = {
    version: '0.5.1', pair: query, comparison: comparePair(query, issued),
    evidence: { kind: '选择文件', algorithm: 'SHA256', hash: query.hash, path: 'private-path' },
    verification: { signer: 'cert', checks: [{ name: '吊销状态', status: 'unknown', detail: '无证据' }] },
    root: 'ca', onlineTime: '', authorization: 'sensitive-value',
  }
  const report = buildReport(stamp, state)
  assert.equal(report.时间戳.serial, stamp.serial)
  assert.equal(report.时间戳.signedDataOid, stamp.signedDataOid)
  assert.equal(report.原文.匹配, true)
  assert.equal(report.离线验证.checks[0].status, 'unknown')
  assert.equal(report.申请响应比对.对象指纹, query.fingerprintSha256)
  assert.doesNotMatch(JSON.stringify(report), /sensitive-value|private-path|raw-data/)
  const pdf = { ...stamp, pdf: { fileSha256: 'first', matches: false } }
  assert.notEqual(stampId(pdf), stampId({ ...pdf, pdf: { fileSha256: 'other' } }))
  assert.equal(buildReport(pdf, state).申请响应比对, '未比对')
  assert.equal(buildReport(pdf, state).时间戳.pdf.matches, false)
})
