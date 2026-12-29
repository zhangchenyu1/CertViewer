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
  signedDataOid: string | null
  signature: string | null
  signerDigest: string | null
  certificateIds: string[]
  verification: Verification
  pdf: null | {
    kind: string; fileSha256: string; revisionBytes: number; fileBytes: number
    computedHash: string; matches: boolean
  }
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

// 相同令牌出现在不同 PDF 或不同修订版中时，必须分别保留各自的原文比对结论。
export function stampId(stamp: Stamp) {
  return stamp.pdf
    ? [stamp.fingerprintSha256, stamp.pdf.fileSha256, stamp.source].join('/')
    : stamp.fingerprintSha256
}

export function displayTime(iso: string, utc: boolean) {
  const date = new Date(Date.parse(iso.replace(/\.\d+Z$/, 'Z')) + (utc ? 0 : 8 * 3600_000))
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

// 仅收集界面已核对的元数据。不要把完整报文、文件路径、原文和网络参数放进报告。
export function buildReport(stamp: Stamp, state: {
  version: string; evidence?: Evidence; pair?: Stamp; comparison: Finding[]
  verification: Verification; root: string; onlineTime: string
}) {
  const { evidence, pair, verification } = state
  return {
    工具: 'CertViewer ' + state.version, 导出时间: new Date().toISOString(),
    时间戳: {
      kind: stamp.kind, source: stamp.source, fingerprintSha256: stamp.fingerprintSha256,
      status: stamp.status, statusText: stamp.statusText, serial: stamp.serial, genTime: stamp.genTime,
      signedDataOid: stamp.signedDataOid,
      policy: stamp.policy, nonce: stamp.nonce, certReq: stamp.certReq,
      algorithm: stamp.algorithm, hash: stamp.hash, signature: stamp.signature, signerDigest: stamp.signerDigest,
      certificateIds: stamp.certificateIds, pdf: stamp.pdf,
    },
    原文: stamp.pdf ? '见 PDF 摘要绑定' : evidence ? {
      kind: evidence.kind, algorithm: evidence.algorithm, hash: evidence.hash,
      匹配: evidence.algorithm === stamp.algorithm && evidence.hash === stamp.hash,
    } : '未提供',
    申请响应比对: pair && !stamp.pdf ? { 对象指纹: pair.fingerprintSha256, 结果: state.comparison } : '未比对',
    离线验证: verification, 指定信任根SHA256: state.root || null,
    服务端返回的签发时间: state.onlineTime || null,
    范围: '按分项结果判断。未检查历史吊销状态，未验证 PDF 签署人身份或全部修订。',
  }
}
