export interface NameAttribute {
  oid: string
  name: string
  value: string
  tag: number
}

export interface Algorithm {
  oid: string
  name: string
  parameters: string | null
}

export interface PublicKey {
  algorithm: Algorithm
  curve: Algorithm | null
  bits: number | null
  fingerprintSha256: string
  bytesHex: string
}

export type Role = 'ca' | 'signature' | 'encryption' | 'dualUse' | 'unspecified'
export type CheckStatus = 'pass' | 'fail' | 'notApplicable'

export interface Check {
  title: string
  status: CheckStatus
  detail: string
  reference: string
}

export interface CertDocument {
  kind: 'certificate' | 'crl'
  source: string
  index: number
  version: number
  issuer: NameAttribute[][]
  subject: NameAttribute[][] | null
  serial: string | null
  validFrom: string
  validUntil: string | null
  signatureAlgorithm: Algorithm
  tbsSignatureAlgorithm: Algorithm
  signatureHex: string
  publicKey: PublicKey | null
  role: Role | null
  keyUsage: string[]
  extensions: {
    oid: string
    name: string
    critical: boolean
    details: string[]
    derHex: string
  }[]
  checks: Check[]
  revokedCount: number
  revocations: { serial: string; date: string; reason: string | null }[]
  fingerprintSha256: string
  derBase64: string
}

export interface ImportIssue {
  source: string
  index: number | null
  message: string
}

export interface ImportResult {
  timestamps: import('./stamp').Stamp[]
  documents: CertDocument[]
  issues: ImportIssue[]
}

export interface Asn1Node {
  label: string
  offset: number
  headerBytes: number
  contentBytes: number
  preview: string
  children: Asn1Node[]
}

export const roles: Record<Role, string> = {
  ca: 'CA 证书',
  signature: '签名用途',
  encryption: '加密用途',
  dualUse: '双用途',
  unspecified: '用途未判定',
}

export const checkStatus: Record<CheckStatus, string> = {
  pass: '符合',
  fail: '不符合',
  notApplicable: '不适用',
}

export const keyUsages = [
  'digitalSignature', 'contentCommitment', 'keyEncipherment', 'dataEncipherment',
  'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly',
]

export function documentTitle(document: CertDocument) {
  const name = (document.subject ?? document.issuer).flat()
  const commonName = name.find(item => item.oid === '2.5.4.3')?.value
  return (document.kind === 'crl' ? 'CRL · ' : '') + (commonName || document.source)
}

export function distinguishedName(groups: NameAttribute[][] | null) {
  return groups?.map(group => group.map(item => item.name + '=' + item.value).join(' + ')).join(', ') || '（空）'
}

// 保留 RDN 顺序，同组属性按原始值比较，避免把显示字符串里的分隔符当成结构。
export function sameName(left: NameAttribute[][] | null, right: NameAttribute[][] | null) {
  if (!left?.length || !right?.length || left.length !== right.length) return false
  const groupKey = (group: NameAttribute[]) => JSON.stringify(group.map(item => [item.oid, item.value]).sort())
  return left.every((group, index) => groupKey(group) === groupKey(right[index]))
}
