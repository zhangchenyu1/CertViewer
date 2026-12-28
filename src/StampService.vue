<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import type { Evidence, Stamp, ServiceResult } from './stamp'
import type { ImportResult } from './model'

const props = defineProps<{ stamp?: Stamp; evidence?: Evidence }>()
const emit = defineEmits<{
  receive: [result: ImportResult, evidence?: Evidence, request?: Stamp]
  verified: [value: string]
  pending: [flag: boolean]
}>()
const routes = {
  rfc3161: 'RFC 3161 · RSA', rfc3161SM2: 'RFC 3161 · SM2', rfc3161V2: 'RFC 3161 V2 · Basic',
  issue: 'JSON · RSA', sm2: 'JSON · SM2', custom: '自定义 RFC 3161',
}
const issuing = props.stamp?.kind === 'request'
const action = ref<'verify' | 'searchSerial' | 'searchResponse'>(props.stamp ? 'verify' : 'searchSerial')
const route = ref<keyof typeof routes>('rfc3161')
const url = ref('')
const authorization = ref('')
const serial = ref(props.stamp?.serial ?? '')
const isVerify = computed(() => !issuing && action.value === 'verify')
const endpoint = computed(() => {
  if (!url.value.trim()) return ''
  const base = url.value.trim().replace(/\/+$/, '')
  if (issuing && route.value === 'custom') return url.value.trim()
  return base + '/' + (issuing ? route.value : isVerify.value ? 'verifTSP' : 'search')
})
const checked = ref(false)
const busy = ref(false)
const error = ref('')
const answer = ref<ServiceResult>()
const allowVerify = computed(() => !isVerify.value || (!!props.evidence &&
  props.evidence.algorithm === props.stamp?.algorithm && props.evidence.hash === props.stamp.hash))
// 内置服务只支持四种摘要算法。自定义 RFC 3161 端点由服务方决定支持范围。
const supported = computed(() => !props.stamp || (!issuing && !isVerify.value) ||
  (issuing && route.value === 'custom') || ['SHA1', 'SHA256', 'SHA512', 'SM3'].includes(props.stamp.algorithm))
const needsAuth = computed(() => !issuing || ['rfc3161V2','issue','sm2'].includes(route.value))
const description = computed(() => issuing ? '将提交当前 TSQ，服务可能计费并留下签发记录' :
  isVerify.value ? '将发送完整 TSR、原文摘要和算法' :
    action.value === 'searchSerial' ? '仅发送流水号' : '将发送完整 TSR')
let revision = 0
watch([endpoint, authorization, action, serial, route, () => props.evidence], () => {
  revision++
  checked.value = false
  answer.value = undefined
  error.value = ''
  emit('verified', '')
}, { flush: 'sync' })
watch([url,route], () => { authorization.value = '' })

async function submit() {
  if (!checked.value || busy.value || !endpoint.value || !supported.value || !allowVerify.value) return
  const op = issuing
    ? { type: ['issue','sm2'].includes(route.value) ? 'issue' : 'rfc', tsq: props.stamp?.derBase64 }
    : action.value === 'searchSerial' ? { type: action.value, serial: serial.value.trim() }
      : { type: action.value, tsp: props.stamp?.derBase64, hash: props.evidence?.hash }
  const current = revision
  const original = props.evidence
  busy.value = true
  checked.value = false
  error.value = ''
  answer.value = undefined
  emit('verified', '')
  emit('pending', true)
  try {
    const result = await invoke<ServiceResult>('tsa_request', {
      params: { endpoint: endpoint.value, authorization: authorization.value, operation: op },
    })
    // 已签发的回包始终保留，避免因界面输入变化丢失已产生的签发记录。
    if (result.imported) emit('receive', result.imported, original, props.stamp)
    if (current !== revision) return
    answer.value = result
    if (result.verifiedTime) emit('verified', result.verifiedTime)
  } catch (e) {
    if (current === revision || issuing) error.value = String(e)
  } finally {
    busy.value = false
    emit('pending', false)
  }
}

async function openRecord(text: string) {
  try {
    const result = await invoke<ImportResult>('import_clipboard', { text })
    if (result.timestamps.length !== 1 || result.timestamps[0].kind !== 'response') {
      throw new Error('记录中没有可用的 TSR')
    }
    emit('receive', result)
  } catch (e) { error.value = String(e) }
}
</script>

<template>
  <details class="card ts-service" :open="!stamp">
    <summary>{{ issuing ? '向 TSA 申请签发' : stamp ? '在线复核与签发记录' : '查询签发记录' }}</summary>
    <fieldset :disabled="busy">
      <label v-if="issuing">签发接口
        <select v-model="route">
          <option v-for="(label, key) in routes" :key="key" :value="key">{{ label }}</option>
        </select>
      </label>
      <div v-else-if="stamp" class="ts-options" role="group" aria-label="服务操作">
        <button v-for="(label,key) in { verify: '在线复核', searchSerial: '按流水号查询', searchResponse: '按响应查询' }"
          :key="key" :aria-pressed="action === key" @click="action = key">{{ label }}</button>
      </div>
      <label v-if="!issuing && action === 'searchSerial'">流水号
        <input v-model="serial" type="text" inputmode="numeric" placeholder="19 位或 32 位数字" maxlength="32" />
      </label>
      <label>{{ route === 'custom' ? '完整 TSA 地址' : '服务地址前缀' }}
        <input v-model="url" type="url" spellcheck="false" autocomplete="off"
          :placeholder="route === 'custom' ? 'https://tsa.example.org/tsa' : 'https://example.org/timestamp/ts/timestamp'" />
      </label>
      <label>Authorization {{ needsAuth ? '（必填）' : '（选填）' }}
        <input v-model="authorization" type="password" autocomplete="off" spellcheck="false"
          :placeholder="route === 'rfc3161V2' ? '完整 Basic 请求头值' : '完整请求头值，含 Bearer 或 Basic 前缀'" />
      </label>
      <small>凭据仅本次界面使用，切换地址将清空。外部地址须使用 HTTPS。</small>
      <code v-if="endpoint">POST {{ endpoint }}</code>
      <p v-if="!supported" class="caution">
        此接口不支持 {{ stamp?.algorithm }}。{{ issuing ? '可选择支持该算法的自定义 RFC 3161 地址。' : '仍可在本地核对摘要。' }}
      </p>
      <p v-else-if="!allowVerify" class="caution">请先核对独立提供的原文或摘要，匹配后才可复核。</p>
      <p v-if="issuing && stamp?.certReq === false" class="caution">此申请未请求返回证书，离线验签可能需要补充证书。</p>
      <div class="ts-row">
        <label class="ts-checkbox"><input v-model="checked" type="checkbox" :disabled="!supported || !allowVerify || !endpoint" />{{ description }}</label>
        <button class="primary" :disabled="busy || !checked || !endpoint || !supported || !allowVerify || (needsAuth && !authorization.trim())"
          @click="submit">{{ busy ? '等待响应…' : issuing ? '提交签发' : isVerify ? '提交复核' : '查询记录' }}</button>
      </div>
    </fieldset>
    <p v-if="error" class="caution" role="alert">{{ error }}{{ issuing ? '。请先核对签发记录，避免重复提交。' : '' }}</p>
    <div v-if="answer && !issuing" aria-live="polite">
      <p v-if="answer.verifiedTime">服务端复核通过，返回时间 {{ answer.verifiedTime }}。令牌签名及信任结果见离线验证。</p>
      <template v-else>
        <p>查询到 {{ answer.records.length }} 条记录</p>
        <div v-for="(record,i) in answer.records" :key="i" class="ts-record">
          <code>{{ record.serial }}</code>
          <span>{{ record.status }} · {{ record.kind }} {{ record.at }} {{ record.error }}</span>
          <button v-if="record.response" @click="openRecord(record.response)">查看 TSR</button>
        </div>
      </template>
    </div>
  </details>
</template>
