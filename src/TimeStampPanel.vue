<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { writeText } from '@tauri-apps/plugin-clipboard-manager'
import { documentTitle, type CertDocument, type ImportResult } from './model'
import {
  buildReport, comparePair, digestText, displayTime, findingLabels, formats, preferredPair, stampId, stampNames,
  type Evidence, type Stamp, type Verification,
} from './stamp'
import { version } from '../package.json'
import OriginalInput from './OriginalInput.vue'
import StampService from './StampService.vue'

const props = defineProps<{
  stamp?: Stamp; mode: '' | 'create' | 'records'; stamps: Stamp[]; certificates: CertDocument[]
  initialEvidence?: Evidence; requested?: string
}>()
const emit = defineEmits<{
  receive: [result: ImportResult, evidence?: Evidence, request?: Stamp]
  show: [id: string]
  original: [id: string, value?: Evidence]
  pending: [value: boolean]
}>()
const evidence = ref<Evidence | undefined>(props.initialEvidence)
const algorithm = ref('SHA256')
const policy = ref('')
const nonce = ref(true)
const certReq = ref(true)
const busy = ref(false)
const error = ref('')
const note = ref('')
const utc = ref(false)
const base64 = ref(false)
const hexSerial = ref(false)
const selectedRoot = ref('')
const onlineTime = ref('')
const verification = shallowRef<Verification | undefined>(props.stamp?.verification)
const roots = computed(() => props.certificates.filter(item => item.role === 'ca'))
const related = computed(() => props.certificates.filter(item =>
  props.stamp?.certificateIds.includes(item.fingerprintSha256) || verification.value?.signer === item.fingerprintSha256))
const pairs = computed(() => props.stamps.filter(item =>
  props.stamp?.kind === 'request' ? !!item.genTime && !item.pdf : item.kind === 'request'))
const pairId = ref(props.stamp?.pdf ? '' : (props.requested ??
  (props.stamp ? preferredPair(props.stamp, pairs.value) : '')))
const pair = computed(() => pairs.value.find(item => stampId(item) === pairId.value))
const comparison = computed(() => {
  if (!props.stamp || !pair.value) return []
  return props.stamp.kind === 'request' ? comparePair(props.stamp, pair.value) : comparePair(pair.value, props.stamp)
})
const matches = computed(() => !!evidence.value && evidence.value.hash === props.stamp?.hash &&
  props.stamp?.algorithm === evidence.value.algorithm)
const serial = computed(() => {
  const number = props.stamp?.serial
  if (!number || !hexSerial.value) return number
  return '0x' + BigInt(number).toString(16).toUpperCase()
})
const signed = computed(() => !!props.stamp?.genTime)
const stampFailure = computed(() => verification.value?.checks.some(check => check.status === 'fail'))
const hashMismatch = computed(() => props.stamp?.pdf ? !props.stamp.pdf.matches : evidence.value && !matches.value)
const failedPair = computed(() => comparison.value.some(item => item.status === 'fail'))

watch(selectedRoot, () => { verification.value = props.stamp?.verification })
watch(algorithm, () => { evidence.value = undefined })

function updateEvidence(value?: Evidence) {
  evidence.value = value
  if (props.stamp) emit('original', stampId(props.stamp), value)
}

async function task(operation: () => Promise<void>) {
  if (busy.value) return
  error.value = note.value = ''
  busy.value = true
  try { await operation() }
  catch (e) { error.value = String(e) }
  finally { busy.value = false }
}

function generate() {
  const original = evidence.value
  if (!original || original.algorithm !== algorithm.value) return
  return task(async () => {
    const parsed = await invoke<ImportResult>('make_request', {
      algorithm: algorithm.value, hash: original.hash, policy: policy.value, nonce: nonce.value, certReq: certReq.value,
    })
    emit('receive', parsed, original)
  })
}

function verify() {
  const stamp = props.stamp
  if (!stamp) return
  const root = roots.value.find(item => item.fingerprintSha256 === selectedRoot.value)
  verification.value = stamp.verification
  return task(async () => {
    verification.value = await invoke<Verification>('verify_stamp', {
      encoded: stamp.derBase64,
      extra: props.certificates.filter(c => !stamp.certificateIds.includes(c.fingerprintSha256)).map(c => c.derBase64),
      root: root?.derBase64 ?? null,
    })
    note.value = '已按签发时间重新验证'
  })
}

function copy(value: string) {
  return task(async () => { await writeText(value); note.value = '已复制' })
}

function report(stamp: Stamp) {
  return JSON.stringify(buildReport(stamp, {
    version, evidence: evidence.value, pair: pair.value, comparison: comparison.value,
    verification: verification.value ?? stamp.verification,
    root: verification.value === stamp.verification ? '' : selectedRoot.value,
    onlineTime: onlineTime.value,
  }))
}

function save(asReport: boolean) {
  const stamp = props.stamp
  if (!stamp) return
  return task(async () => {
    const saved = await invoke<boolean>('save_artifact', {
      format: asReport ? 'json' : formats[stamp.kind],
      content: asReport ? report(stamp) : stamp.derBase64,
    })
    note.value = saved ? '文件已保存' : ''
  })
}

function received(result: ImportResult, original?: Evidence, request?: Stamp) {
  emit('receive', result, original, request)
}
</script>

<template>
  <div class="stamp-panel">
    <p v-if="error" class="errors" role="alert">{{ error }}</p>
    <p v-else-if="note" class="ts-note" role="status">{{ note }}</p>
    <section v-if="mode === 'create'" class="card ts-create">
      <div class="section-header">
        <h2>生成时间戳申请</h2><span class="chip">本地生成 · TSQ</span>
      </div>
      <p class="muted">先计算原文摘要，再生成申请。生成后可保存或手动提交给时间戳服务。</p>
      <div class="ts-row">
        <label>摘要算法
          <select v-model="algorithm">
            <option v-for="item in ['SHA256', 'SM3', 'SHA512', 'SHA384', 'SHA1']" :key="item">{{ item }}</option>
          </select>
        </label>
        <label class="ts-grow">策略 OID（选填）<input v-model="policy" placeholder="留空时由 TSA 决定" /></label>
      </div>
      <small v-if="algorithm === 'SHA1'" class="caution">SHA-1 仅用于兼容旧系统，新申请建议选 SHA-256 或 SM3。</small>
      <OriginalInput :algorithm="algorithm" @changed="updateEvidence" />
      <code v-if="evidence" class="ts-note">{{ evidence.hash }}</code>
      <div class="ts-row">
        <label class="ts-checkbox"><input v-model="nonce" type="checkbox" />加入随机数</label>
        <label class="ts-checkbox"><input v-model="certReq" type="checkbox" />请求返回证书</label>
        <button class="primary" :disabled="busy || !evidence" @click="generate">生成 TSQ</button>
      </div>
    </section>
    <template v-else-if="stamp">
      <div class="ts-row">
        <span class="chip" :class="{fail: stamp.status !== null && stamp.status > 1}">
          {{ stamp.statusText || (signed ? '独立令牌' : '申请未包含签发时间') }}
        </span>
        <span v-if="stampFailure || hashMismatch || failedPair" class="chip fail">存在未通过项</span>
        <span class="ts-grow"></span>
        <button :disabled="busy" @click="copy(stamp.derBase64)">复制 Base64</button>
        <button :disabled="busy" @click="save(false)">保存 {{ formats[stamp.kind].toUpperCase() }}</button>
        <button :disabled="busy" @click="save(true)">导出报告</button>
      </div>
      <section v-if="stamp.hash" class="card ts-data">
        <dl class="fields">
          <template v-if="stamp.genTime">
            <dt>签发时间</dt>
            <dd class="ts-row">
              <strong>{{ displayTime(stamp.genTime, utc) }}</strong>
              <button class="text-button" @click="utc = !utc">{{ utc ? 'UTC' : '北京时间' }} ⇄</button>
            </dd>
            <dt>流水号</dt>
            <dd class="ts-row">
              <code>{{ serial }}</code><button class="text-button" @click="hexSerial = !hexSerial">{{ hexSerial ? '十六进制' : '十进制' }} ⇄</button>
              <button class="text-button" @click="copy(serial ?? '')">复制</button>
            </dd>
            <dt>令牌签名算法</dt><dd>{{ stamp.signature }} · {{ stamp.signerDigest }}</dd>
            <dt>令牌封装</dt>
            <dd>{{ stamp.signedDataOid === '1.2.156.10197.6.1.4.2.2' ? '国密' : 'CMS' }} SignedData · <code>{{ stamp.signedDataOid }}</code></dd>
          </template>
          <dt>{{ stamp.kind === 'request' ? '申请摘要' : '戳内摘要' }}</dt>
          <dd>
            <div class="ts-row"><b>{{ stamp.algorithm }}</b>
              <button class="text-button" @click="base64 = !base64">{{ base64 ? 'Base64' : 'Hex' }} ⇄</button>
              <button class="text-button" @click="copy(digestText(stamp.hash,base64))">复制</button>
            </div>
            <code>{{ digestText(stamp.hash,base64) }}</code>
          </dd>
          <dt>策略 OID</dt><dd><code>{{ stamp.policy || '未指定' }}</code></dd>
          <dt>随机数</dt><dd><code>{{ stamp.nonce ?? '未指定' }}</code></dd>
          <template v-if="stamp.certReq !== null"><dt>请求返回证书</dt><dd>{{ stamp.certReq ? '是' : '否' }}</dd></template>
        </dl>
      </section>
      <section v-if="stamp.pdf" class="card">
        <h2>{{ stamp.pdf.kind }} <span class="chip" :class="stamp.pdf.matches ? 'pass' : 'fail'">{{ stamp.pdf.matches ? '摘要一致' : '摘要不一致' }}</span></h2>
        <p>{{ stamp.pdf.kind === '文档时间戳' ? 'PDF ByteRange 所覆盖字节的摘要' : 'CMS 签名值的摘要' }}</p>
        <code>{{ stamp.pdf.computedHash }}</code>
        <p>签名修订版 {{ stamp.pdf.revisionBytes }} 字节 · 当前文件 {{ stamp.pdf.fileBytes }} 字节</p>
        <p v-if="stamp.pdf.fileBytes > stamp.pdf.revisionBytes" class="caution">文件含后续更新，此时间戳不覆盖后续修订。</p>
        <p class="muted">本项未验证 PDF 签署人身份与文档签名。</p>
      </section>
      <section v-else-if="stamp.hash" class="card">
        <div class="section-header">
          <h2>核对原文</h2>
          <span class="chip" :class="evidence ? matches ? 'pass' : 'fail' : ''">
            {{ evidence ? matches ? '摘要一致' : '摘要不一致' : '未核对' }}
          </span>
        </div>
        <OriginalInput :algorithm="stamp.algorithm" :expected="stamp.hash" @changed="updateEvidence" />
        <div v-if="evidence" class="ts-note" :class="{ 'ts-alert': !matches }" role="status">
          {{ evidence.kind }} · {{ evidence.algorithm }} <code>{{ digestText(evidence.hash, base64) }}</code>
        </div>
      </section>
      <section v-if="stamp.hash && !stamp.pdf" class="card">
        <h2>申请与响应比对</h2>
        <select v-model="pairId" aria-label="比对对象">
          <option value="">{{ pairs.length ? '选择比对对象' : '请再打开一份' + (signed ? '时间戳申请' : '响应或令牌') }}</option>
          <option v-for="candidate in pairs" :key="stampId(candidate)" :value="stampId(candidate)">
            {{ candidate.source }} · {{ stampNames[candidate.kind] }} · {{ candidate.serial || candidate.nonce || candidate.hash.slice(0,16) }}
          </option>
        </select>
        <div v-if="pair" class="ts-results">
          <div v-for="check in comparison" :key="check.name">
            <span class="chip" :class="check.status">{{ findingLabels[check.status] }}</span>
            <b>{{ check.name }}</b><span>{{ check.detail }}</span>
          </div>
        </div>
      </section>
      <section v-if="signed" class="card">
        <div class="section-header"><h2>令牌签名与信任</h2><small>以戳内签发时间为准</small></div>
        <div class="ts-row">
          <select v-model="selectedRoot" class="ts-grow" aria-label="信任根" :disabled="busy">
            <option value="">未指定信任根 · 可从“打开文件”导入根和中间证书</option>
            <option v-for="cert in roots" :key="cert.fingerprintSha256" :value="cert.fingerprintSha256">
              {{ documentTitle(cert) }} · {{ cert.fingerprintSha256 }}
            </option>
          </select>
          <button :disabled="busy" @click="verify">重新验证</button>
        </div>
        <div class="ts-results" aria-live="polite">
          <div v-for="check in verification?.checks" :key="check.name">
            <span class="chip" :class="check.status">{{ findingLabels[check.status] }}</span>
            <b>{{ check.name }}</b><span>{{ check.detail }}</span>
          </div>
        </div>
        <button v-for="cert in related" :key="cert.fingerprintSha256" class="text-button ts-link" @click="emit('show',cert.fingerprintSha256)">
          {{ verification?.signer === cert.fingerprintSha256 ? '签名证书' : '随附证书' }} · {{ documentTitle(cert) }} →
        </button>
      </section>
    </template>
    <StampService v-if="mode === 'records' || (stamp && stamp.kind !== 'token' && stamp.hash)"
      :stamp="stamp" :evidence="evidence" @receive="received" @verified="onlineTime = $event" @pending="emit('pending',$event)" />
  </div>
</template>
