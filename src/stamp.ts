import type { ImportResult } from './model'

export type Finding = { name: string; status: 'pass' | 'fail' | 'unknown'; detail: string }
export interface Verification { signer: string | null; checks: Finding[] }
export interface Stamp {
  kind: 'request' | 'response' | 'token'
  source: string
  fingerprintSha256: string
  derBase64: string
  status: number | null
  statusText: string
  policy: string | null
  nonce: string | null
  certReq: boolean | null
  algorithm: string
  hash: string
  serial: string | null
  genTime: string | null
  signature: string | null
  signerDigest: string | null
  certificateIds: string[]
  verification: Verification

}

export interface ServiceResult {
  imported: ImportResult | null
  verifiedTime: string | null
  records: { serial: string; kind: string; status: string; at: string; error: string; response: string | null }[]
}
export interface Evidence { hash: string; algorithm: string; kind: string }
export const stampNames = { request: '时间戳申请', response: '时间戳响应', token: '时间戳令牌' }
export const formats = { request: 'tsq', response: 'tsr', token: 'tst' }
export const findingLabels = { pass: '通过', fail: '未通过', unknown: '未确认' }

export function stampId(item: Stamp) { return item.fingerprintSha256 }

export function displayTime(iso: string, utc: boolean) {
  const date = new Date(Date.parse(iso) + (utc ? 0 : 8 * 3600_000))
  return date.toISOString().slice(0, 19).replace('T', ' ') + (iso.match(/\.\d+/)?.[0] ?? '')
}

export function digestText(hash: string, base64: boolean) {
  if (!base64) return hash
  return btoa((hash.match(/../g) ?? []).map(v => String.fromCharCode(parseInt(v, 16))).join(''))
}

export function comparePair(query: Stamp, response: Stamp): Finding[] {
  const checks: Finding[] = []
  function compare(name: string, expected: string | null, received: string | null) {
    checks.push({
      name, status: expected === null ? 'unknown' : expected === received ? 'pass' : 'fail',
      detail: expected === null ? '申请未指定' : expected === received ? '一致' :
        '申请 ' + expected + '，响应 ' + (received ?? '缺失'),
    })
  }
  compare('摘要算法', query.algorithm, response.algorithm)
  compare('摘要值', query.hash, response.hash)
  compare('策略 OID', query.policy, response.policy)
  compare('随机数', query.nonce, response.nonce)
  if (query.certReq && response.kind === 'response') {
    const present = response.certificateIds.length > 0
    checks.push({ name: '请求返回证书', status: present ? 'pass' : 'fail', detail: present ? '已携带证书' : '缺少证书' })
  }
  return checks
}

export function preferredPair(stamp: Stamp, candidates: Stamp[]) {
  // 缺少 nonce 时只能按摘要缩小范围，多个候选必须由用户选择。
  const same = candidates.filter(item => item.hash === stamp.hash && item.algorithm === stamp.algorithm)
  const exact = same.filter(item => item.nonce === stamp.nonce)
  if (exact.length === 1) return stampId(exact[0])
  return same.length === 1 ? stampId(same[0]) : ''
}
