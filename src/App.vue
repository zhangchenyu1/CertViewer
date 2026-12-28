<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { getVersion } from '@tauri-apps/api/app'
import { invoke, isTauri } from '@tauri-apps/api/core'
import type { UnlistenFn } from '@tauri-apps/api/event'
import { getCurrentWebview } from '@tauri-apps/api/webview'
import { readText, writeText } from '@tauri-apps/plugin-clipboard-manager'
import { open } from '@tauri-apps/plugin-dialog'
import { relaunch } from '@tauri-apps/plugin-process'
import { check, type Update } from '@tauri-apps/plugin-updater'
import { version as defaultVersion } from '../package.json'
import icon from '../src-tauri/icons/32x32.png'
import Asn1Tree from './Asn1Tree.vue'
import TimeStampPanel from './TimeStampPanel.vue'
import { stampId, stampNames, formats, type Evidence, type Stamp } from './stamp'
import {
  checkStatus, distinguishedName, documentTitle, keyUsages, roles, sameName,
  type Asn1Node, type CertDocument, type ImportIssue, type ImportResult,
} from './model'

const tabs = [
  { id: 'overview', label: '概览' },
  { id: 'extensions', label: '扩展' },
  { id: 'checks', label: '结构检查' },
  { id: 'asn1', label: 'ASN.1' },
  { id: 'hex', label: '十六进制' },
  { id: 'compare', label: '双证书比对' },
] as const
type Tab = typeof tabs[number]['id']

const desktop = isTauri()
const version = ref(defaultVersion)
const documents = shallowRef<CertDocument[]>([])
const stamps = shallowRef<Stamp[]>([])
const mode = ref<'' | 'create' | 'records'>('')
const pending = ref(false)
const evidence = new Map<string, Evidence>()
const requested = new Map<string, string>()
const issues = shallowRef<ImportIssue[]>([])
const selected = ref('')
const tab = ref<Tab>('overview')
const filter = ref('')
const importing = ref(false)
const dropping = ref(false)
const notice = ref('')
const importError = ref('')
const active = computed(() => documents.value.find(item => item.fingerprintSha256 === selected.value))
const activeStamp = computed(() => stamps.value.find(item => stampId(item) === selected.value))
const file = computed(() => active.value ?? activeStamp.value)
const visibleStamps = computed(() => stamps.value.filter(item =>
  [item.source, item.serial, item.algorithm, item.hash, stampNames[item.kind]].some(value =>
    value?.toLowerCase().includes(filter.value.trim().toLowerCase()))))
const total = computed(() => documents.value.length + stamps.value.length)
const visibleTabs = computed(() => activeStamp.value
  ? tabs.filter(entry => ['overview','asn1','hex'].includes(entry.id)) : tabs)
const visibleDocuments = computed(() => {
  const search = filter.value.trim().toLowerCase()
  return documents.value.filter(item =>
    [item.source, documentTitle(item), item.serial, item.publicKey?.algorithm.name]
      .some(value => value?.toLowerCase().includes(search)),
  )
})

const certificates = computed(() => documents.value.filter(item => item.kind === 'certificate'))
const leftId = ref('')
const rightId = ref('')
const left = computed(() => certificates.value.find(item => item.fingerprintSha256 === leftId.value))
const right = computed(() => certificates.value.find(item => item.fingerprintSha256 === rightId.value))
const tree = shallowRef<Asn1Node>()
const treeError = ref('')
const treeLoading = ref(false)
const treeFor = ref('')
const hexOffset = ref(0)
const pageSize = 512
const rawBytes = computed(() => tab.value === 'hex' && file.value ? atob(file.value.derBase64) : '')
const hexPage = computed(() => {
  const lines: string[] = []
  const end = Math.min(hexOffset.value + pageSize, rawBytes.value.length)
  for (let index = hexOffset.value; index < end; index += 16) {
    const bytes = rawBytes.value.slice(index, Math.min(index + 16, end))
    const hex = Array.from(bytes, character => character.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')).join(' ')
    const ascii = bytes.replace(/[^\x20-\x7e]/g, '.')
    lines.push(index.toString(16).toUpperCase().padStart(8, '0') + '  ' + hex.padEnd(47) + '  |' + ascii + '|')
  }
  return lines.join('\n')
})

const help = ref<HTMLDialogElement>()
const updaterEnabled = ref(false)
const updateState = ref<'idle' | 'checking' | 'current' | 'available' | 'installing' | 'restart' | 'error'>('idle')
const updateMessage = ref('')
const updateTotal = ref<number>()
const updateDownloaded = ref(0)
const update = shallowRef<Update>()
let unlistenDrop: UnlistenFn | undefined
let alive = true

onMounted(async () => {
  window.addEventListener('keydown', handleShortcut)
  if (desktop) {
    try {
      const [appVersion, enabled] = await Promise.all([getVersion(), invoke<boolean>('has_updater')])
      version.value = appVersion
      updaterEnabled.value = enabled
      const unlisten = await getCurrentWebview().onDragDropEvent(event => {
        dropping.value = event.payload.type === 'enter' || event.payload.type === 'over'
        if (event.payload.type === 'drop') void importPaths(event.payload.paths)
      })
      if (alive) unlistenDrop = unlisten
      else unlisten()
    } catch (error) {
      importError.value = errorText(error)
    }
  }
})

onUnmounted(() => {
  alive = false
  unlistenDrop?.()
  window.removeEventListener('keydown', handleShortcut)
})

watch([selected, tab], () => {
  if (tab.value === 'asn1' && file.value) void loadTree(file.value)
})

function handleShortcut(event: KeyboardEvent) {
  if (pending.value || !desktop || !(event.metaKey || event.ctrlKey)) return
  const key = event.key.toLowerCase()
  if (key === 'o' && !event.shiftKey) {
    event.preventDefault()
    void chooseFiles()
  } else if (key === 'v' && event.shiftKey) {
    event.preventDefault()
    void pasteCertificate()
  }
}

function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

async function chooseFiles() {
  if (!desktop || importing.value) return
  try {
    const files = await open({
      multiple: true,
      filters: [
        { name: '证书、时间戳与 PDF', extensions: ['tsq', 'tsr', 'tst', 'pdf', 'cer', 'crt', 'der', 'pem', 'p7b', 'p7c', 'crl'] },
        { name: '所有文件', extensions: ['*'] },
      ],
    })
    if (files) await importPaths(Array.isArray(files) ? files : [files])
  } catch (error) {
    importError.value = errorText(error)
  }
}

function importPaths(paths: string[]) {
  return importDocuments(() => invoke('import_files', { paths }))
}

function pasteCertificate() {
  return importDocuments(async () => invoke('import_clipboard', { text: await readText() }))
}

function openExamples() {
  return importDocuments(() => invoke('import_examples'))
}

async function importDocuments(loader: () => Promise<ImportResult>) {
  if (importing.value || pending.value) return
  importing.value = true
  notice.value = ''
  importError.value = ''
  issues.value = []
  try {
    const result = await loader()
    receive(result)
  } catch (error) {
    importError.value = errorText(error)
  } finally {
    importing.value = false
  }
}

function recordOriginal(id: string, original?: Evidence) {
  if (original) evidence.set(id, original)
  else evidence.delete(id)
}

function receive(result: ImportResult, original?: Evidence, request?: Stamp) {
  issues.value = result.issues
  importError.value = ''
  const all = new Map(documents.value.map(item => [item.fingerprintSha256, item]))
  const times = new Map(stamps.value.map(item => [stampId(item), item]))
  const previous = total.value
  for (const item of result.documents) all.set(item.fingerprintSha256, item)
  for (const item of result.timestamps) {
    const id = stampId(item)
    times.set(id, item)
    if (original && original.algorithm === item.algorithm) recordOriginal(id, original)
    // 在线签发始终和本次请求绑定，即使服务返回错误的摘要或随机数，也不能自动换一份申请。
    if (request) requested.set(id, stampId(request))
  }
  documents.value = [...all.values()]
  stamps.value = [...times.values()]
  selectPair()
  const first = result.timestamps.find(item => item.kind === 'response') ?? result.timestamps[0]
  const id = first ? stampId(first) : result.documents[0]?.fingerprintSha256
  if (id) {
    filter.value = ''
    show(id)
    notice.value = '新增 ' + (total.value - previous) + ' 项，已合并重复对象'
  }
}

function show(id: string, tool: '' | 'create' | 'records' = '') {
  if (id !== selected.value || tool !== mode.value) {
    hexOffset.value = 0
    tab.value = 'overview'
  }
  selected.value = id
  mode.value = tool
}

function removeDocument() {
  const id = selected.value
  evidence.delete(id)
  requested.delete(id)
  documents.value = documents.value.filter(item => item.fingerprintSha256 !== id)
  stamps.value = stamps.value.filter(item => stampId(item) !== id)
  show(stamps.value.length ? stampId(stamps.value[0]) : documents.value[0]?.fingerprintSha256 ?? '')
  selectPair()
}

function selectPair() {
  const pool = certificates.value
  if (!pool.some(item => item.fingerprintSha256 === leftId.value)) {
    leftId.value = (pool.find(item => item.role === 'signature') ?? pool[0])?.fingerprintSha256 ?? ''
  }
  const others = pool.filter(item => item.fingerprintSha256 !== leftId.value)
  if (!others.some(item => item.fingerprintSha256 === rightId.value)) {
    const matched = others.find(item => item.role === 'encryption' && sameName(item.subject, left.value?.subject ?? null))
    rightId.value = (matched ?? others.find(item => item.role === 'encryption') ?? others[0])?.fingerprintSha256 ?? ''
  }
}

async function loadTree(document: CertDocument | Stamp) {
  if (treeFor.value === document.fingerprintSha256) return
  treeFor.value = document.fingerprintSha256
  tree.value = undefined
  treeError.value = ''
  treeLoading.value = true
  try {
    const result = await invoke<Asn1Node>('read_asn1', { derBase64: document.derBase64 })
    if (treeFor.value === document.fingerprintSha256) tree.value = result
  } catch (error) {
    if (treeFor.value === document.fingerprintSha256) treeError.value = errorText(error)
  } finally {
    if (treeFor.value === document.fingerprintSha256) treeLoading.value = false
  }
}

function locateByte(offset: number) {
  hexOffset.value = Math.floor(offset / pageSize) * pageSize
  tab.value = 'hex'
}

async function copy(value: string, label: string) {
  try {
    await writeText(value)
    notice.value = '已复制' + label
  } catch (error) {
    importError.value = errorText(error)
  }
}

function validity(document: CertDocument) {
  const from = Date.parse(document.validFrom)
  const until = document.validUntil ? Date.parse(document.validUntil) : Number.NaN
  const now = Date.now()
  if (now < from) return '尚未生效'
  if (now > until) return '已过期'
  if (Number.isFinite(until)) return '在有效期内'
  return '无结束时间'
}

async function checkUpdates() {
  if (!updaterEnabled.value || updateState.value === 'checking' || updateState.value === 'installing') return
  updateState.value = 'checking'
  updateMessage.value = ''
  try {
    await update.value?.close()
    update.value = (await check({ timeout: 15_000 })) ?? undefined
    updateState.value = update.value ? 'available' : 'current'
  } catch (error) {
    updateState.value = 'error'
    updateMessage.value = '无法检查更新：' + errorText(error)
  }
}

async function installUpdate() {
  const candidate = update.value
  if (!candidate || updateState.value === 'installing') return
  updateState.value = 'installing'
  updateTotal.value = undefined
  updateDownloaded.value = 0
  try {
    await candidate.downloadAndInstall(event => {
      if (event.event === 'Started') updateTotal.value = event.data.contentLength
      if (event.event === 'Progress') updateDownloaded.value += event.data.chunkLength
    })
    updateState.value = 'restart'
  } catch (error) {
    updateState.value = 'error'
    updateMessage.value = '更新失败：' + errorText(error)
  }
}

async function restartApp() {
  try {
    await relaunch()
  } catch (error) {
    updateMessage.value = '无法重启应用：' + errorText(error)
  }
}
</script>

<template>
  <header class="toolbar">
    <div class="brand">
      <img :src="icon" width="30" height="30" alt="">
      <span>CertViewer</span>
    </div>
    <div class="tools" :inert="pending">
      <button type="button" :aria-pressed="mode === 'create'" @click="show('', 'create')">新建申请</button>
      <button type="button" :aria-pressed="mode === 'records'" @click="show('', 'records')">签发记录</button>
      <button class="primary" type="button" @click="chooseFiles" :disabled="!desktop || importing">打开文件</button>
      <button type="button" @click="pasteCertificate" :disabled="!desktop || importing">粘贴导入</button>
      <button class="quiet" type="button" @click="help?.showModal()">帮助</button>
    </div>
  </header>

  <main class="workspace">
    <aside :inert="pending" class="library" aria-label="已导入对象">
      <div class="library-heading"><h2>已导入</h2><span class="count">{{ total }}</span></div>
      <label v-if="total" class="filter">
        <span class="visually-hidden">筛选文件、主体或序列号</span>
        <input v-model="filter" type="search" placeholder="筛选文件、主体或序列号">
      </label>
      <div v-if="visibleStamps.length || visibleDocuments.length" class="items">
        <button v-for="item in visibleStamps" :key="stampId(item)" type="button"
          class="item" :class="{ selected: selected === stampId(item) }" :aria-pressed="selected === stampId(item)"
          @click="show(stampId(item))">
          <strong>{{ item.pdf?.kind ?? stampNames[item.kind] }}</strong>
          <span :title="item.source">{{ item.source }}</span>
          <small>{{ formats[item.kind].toUpperCase() }} · {{ item.algorithm || item.statusText }} · {{ item.serial || item.nonce || item.hash.slice(0,12) }}</small>
        </button>
        <button v-for="item in visibleDocuments" :key="item.fingerprintSha256"
          type="button" class="item" :class="{ selected: selected === item.fingerprintSha256 }"
          :aria-pressed="selected === item.fingerprintSha256" @click="show(item.fingerprintSha256)">
          <strong>{{ documentTitle(item) }}</strong>
          <span>{{ item.source }}<template v-if="item.index > 1"> · #{{ item.index }}</template></span>
          <small>{{ item.publicKey?.algorithm.name ?? 'CRL' }}<template v-if="item.role"> · {{ roles[item.role] }}</template></small>
        </button>
      </div>
      <p v-else class="muted library-empty">{{ filter ? '没有匹配项' : '暂无文件' }}</p>
    </aside>

    <section class="detail" :class="{ dropping }" aria-label="对象详情">
      <div v-if="dropping" class="drop-feedback">松开以导入文件</div>
      <div v-if="importError || issues.length" class="errors" role="alert">
        <strong v-if="importError">{{ importError }}</strong>
        <div v-if="issues.length">
          <strong>有 {{ issues.length }} 项未导入</strong>
          <ul>
            <li v-for="(issue, index) in issues" :key="index">
              {{ issue.source }}<template v-if="issue.index"> [{{ issue.index }}]</template> · {{ issue.message }}
            </li>
          </ul>
        </div>
      </div>

      <div v-if="activeStamp" class="detail-header" :inert="pending">
        <div>
          <h1>{{ activeStamp.pdf?.kind ?? stampNames[activeStamp.kind] }}</h1>
          <p class="muted">{{ activeStamp.source }} · {{ formats[activeStamp.kind].toUpperCase() }} · RFC 3161</p>
        </div>
        <button class="quiet" @click="removeDocument">移除</button>
      </div>
      <div v-else-if="active" class="detail-header">
        <div>
          <div class="heading-row">
            <h1>{{ documentTitle(active) }}</h1>
            <span class="chip">{{ active.publicKey?.algorithm.name ?? 'CRL' }}</span>
            <span v-if="active.kind === 'certificate'" class="chip" :class="{ caution: validity(active) !== '在有效期内' }">
              {{ validity(active) }}
            </span>
          </div>
          <p class="muted">{{ active.source }} · {{ active.kind === 'crl' ? 'CRL' : 'X.509' }} v{{ active.version }}</p>
        </div>
        <button type="button" class="quiet" @click="removeDocument">移除</button>
      </div>

      <nav v-if="file" class="tabs" :inert="pending" aria-label="对象视图">
        <button v-for="entry in visibleTabs" :key="entry.id" type="button" :class="{ current: tab === entry.id }"
          :aria-pressed="tab === entry.id" @click="tab = entry.id">{{ entry.label }}</button>
      </nav>

      <div v-if="!file && !mode" class="empty">
        <div class="empty-mark" aria-hidden="true"><img :src="icon" width="40" height="40" alt=""></div>
        <h1>打开证书、时间戳或 PDF</h1>
        <p>拖入文件或粘贴 Base64，自动识别 TSQ、TSR、TST 和证书。</p>
        <div class="empty-actions">
          <button class="primary" type="button" @click="chooseFiles" :disabled="!desktop || importing">打开文件</button>
          <button type="button" @click="openExamples" :disabled="!desktop || importing">证书示例</button>
          <button type="button" :disabled="!desktop || importing" @click="importDocuments(() => invoke('stamp_examples'))">时间戳示例</button>
        </div>
      </div>

      <div v-else class="detail-body">
        <TimeStampPanel v-if="activeStamp || mode" v-show="tab === 'overview'" :key="selected || mode"
          :stamp="activeStamp" :mode="mode" :stamps="stamps" :certificates="certificates"
          :initial-evidence="evidence.get(selected)" :requested="requested.get(selected)"
          @receive="receive" @show="show" @original="recordOriginal" @pending="pending = $event" />
        <template v-if="active && tab === 'overview'">
          <section class="card">
            <h2>基本信息</h2>
            <dl class="fields">
              <dt v-if="active.kind === 'certificate'">主体 DN</dt>
              <dd v-if="active.kind === 'certificate'">{{ distinguishedName(active.subject) }}</dd>
              <dt>颁发者 DN</dt><dd>{{ distinguishedName(active.issuer) }}</dd>
              <dt>{{ active.kind === 'crl' ? 'CRL 编号' : '序列号' }}</dt><dd><code>{{ active.serial ?? '无' }}</code></dd>
              <dt>{{ active.kind === 'crl' ? 'thisUpdate' : '生效时间' }}</dt><dd>{{ active.validFrom }}</dd>
              <dt>{{ active.kind === 'crl' ? 'nextUpdate' : '到期时间' }}</dt><dd>{{ active.validUntil ?? '无' }}</dd>
              <dt>SHA-256</dt>
              <dd class="fingerprint"><code>{{ active.fingerprintSha256 }}</code>
                <button class="text-button" type="button" @click="copy(active.fingerprintSha256, '指纹')">复制</button>
              </dd>
            </dl>
          </section>
          <section class="card">
            <h2>算法与用途</h2>
            <dl class="fields">
              <dt>签名算法</dt><dd>{{ active.signatureAlgorithm.name }} <code>{{ active.signatureAlgorithm.oid }}</code></dd>
              <dt>外层签名参数</dt><dd><code>{{ active.signatureAlgorithm.parameters ?? '缺省' }}</code></dd>
              <dt>TBS 签名算法</dt><dd>{{ active.tbsSignatureAlgorithm.name }} <code>{{ active.tbsSignatureAlgorithm.oid }}</code></dd>
              <dt>TBS 签名参数</dt><dd><code>{{ active.tbsSignatureAlgorithm.parameters ?? '缺省' }}</code></dd>
              <template v-if="active.publicKey">
                <dt>公钥算法</dt><dd>{{ active.publicKey.algorithm.name }} <code>{{ active.publicKey.algorithm.oid }}</code></dd>
                <dt v-if="active.publicKey.curve">曲线</dt>
                <dd v-if="active.publicKey.curve">{{ active.publicKey.curve.name }} <code>{{ active.publicKey.curve.oid }}</code></dd>
                <dt v-if="active.publicKey.bits">公钥位数</dt><dd v-if="active.publicKey.bits">{{ active.publicKey.bits }} 位</dd>
                <dt>Key Usage</dt><dd>{{ active.keyUsage.join(' · ') || '未提供' }}</dd>
                <dt>公钥字节</dt><dd><code>{{ active.publicKey.bytesHex }}</code></dd>
              </template>
              <dt>签名字节</dt><dd><code>{{ active.signatureHex }}</code></dd>
            </dl>
          </section>
          <section v-if="active.kind === 'crl'" class="card">
            <h2>吊销条目 · {{ active.revokedCount }}</h2>
            <p v-if="active.revokedCount > active.revocations.length" class="muted">显示前 {{ active.revocations.length }} 条</p>
            <table v-if="active.revocations.length">
              <thead><tr><th>序列号</th><th>吊销时间</th><th>原因</th></tr></thead>
              <tbody><tr v-for="(item, index) in active.revocations" :key="index">
                <td><code>{{ item.serial }}</code></td><td>{{ item.date }}</td><td>{{ item.reason ?? '未提供' }}</td>
              </tr></tbody>
            </table>
          </section>
        </template>

        <template v-if="active && tab === 'extensions'">
          <p v-if="!active.extensions.length" class="muted">未提供扩展。</p>
          <details v-for="(field, index) in active.extensions" :key="index" class="card extension">
            <summary><strong>{{ field.name }}</strong> <code>{{ field.oid }}</code>
              <span v-if="field.critical" class="chip caution">关键</span>
            </summary>
            <ul v-if="field.details.length"><li v-for="(line, n) in field.details" :key="n">{{ line }}</li></ul>
            <h3>扩展值 DER</h3>
            <code>{{ field.derHex }}</code>
          </details>
        </template>

        <template v-if="active && tab === 'checks'">
          <section class="card">
            <h2>RFC 5280 · 结构检查</h2>
            <p class="muted">结果仅涵盖下列字段规则。签名、证书链和吊销状态有待独立验证。</p>
            <ul class="checks">
              <li v-for="item in active.checks" :key="item.title">
                <span class="chip" :class="item.status">{{ checkStatus[item.status] }}</span>
                <div><strong>{{ item.title }}</strong><p>{{ item.detail }}</p><small>{{ item.reference }}</small></div>
              </li>
            </ul>
          </section>
        </template>

        <template v-if="tab === 'asn1'">
          <section class="card">
            <h2>ASN.1 结构</h2>
            <p v-if="treeLoading" class="muted">正在解析 ASN.1…</p>
            <p v-else-if="treeError" class="caution">{{ treeError }}</p>
            <Asn1Tree v-else-if="tree" :node="tree" :depth="0" @locate="locateByte" />
          </section>
        </template>

        <template v-if="tab === 'hex'">
          <section class="card">
            <div class="section-header">
              <h2>原始 DER · {{ rawBytes.length }} 字节</h2>
              <div class="pagination">
                <button type="button" :disabled="hexOffset === 0" @click="hexOffset -= pageSize">上一页</button>
                <button type="button" :disabled="hexOffset + pageSize >= rawBytes.length" @click="hexOffset += pageSize">下一页</button>
              </div>
            </div>
            <pre class="hex">{{ hexPage }}</pre>
          </section>
        </template>

        <template v-if="tab === 'compare'">
          <section class="card">
            <h2>签名证书与加密证书</h2>
            <p v-if="certificates.length < 2" class="muted">导入两张证书即可查看 DN、公钥与用途差异。</p>
            <div v-else class="pair-selects">
              <label>签名证书<select v-model="leftId" @change="selectPair">
                <option v-for="item in certificates" :key="item.fingerprintSha256" :value="item.fingerprintSha256">
                  {{ documentTitle(item) }} · {{ item.source }} · {{ item.serial }}
                </option>
              </select></label>
              <label>加密证书<select v-model="rightId">
                <option v-for="item in certificates.filter(cert => cert.fingerprintSha256 !== leftId)"
                  :key="item.fingerprintSha256" :value="item.fingerprintSha256">
                  {{ documentTitle(item) }} · {{ item.source }} · {{ item.serial }}
                </option>
              </select></label>
            </div>
            <template v-if="left && right">
              <dl class="fields">
                <dt>主体 DN</dt><dd>{{ sameName(left.subject, right.subject) ? '属性与顺序一致' : '属性或顺序不同' }}</dd>
                <dt>颁发者 DN</dt><dd>{{ sameName(left.issuer, right.issuer) ? '属性与顺序一致' : '属性或顺序不同' }}</dd>
                <dt>公钥编码</dt><dd>{{ left.publicKey?.fingerprintSha256 === right.publicKey?.fingerprintSha256 ? '公钥编码相同' : '公钥编码不同' }}</dd>
                <dt>用途判定</dt><dd>{{ roles[left.role ?? 'unspecified'] }} / {{ roles[right.role ?? 'unspecified'] }}</dd>
              </dl>
              <table>
                <thead><tr><th>Key Usage</th><th>签名证书</th><th>加密证书</th></tr></thead>
                <tbody><tr v-for="usage in keyUsages" :key="usage">
                  <td>{{ usage }}</td><td>{{ left.keyUsage.includes(usage) ? '有' : '—' }}</td><td>{{ right.keyUsage.includes(usage) ? '有' : '—' }}</td>
                </tr></tbody>
              </table>
            </template>
          </section>
        </template>
      </div>
    </section>
  </main>

  <footer class="status"><span role="status">{{ pending ? '等待时间戳服务…' : importing ? '正在导入…' : notice || '本地解析' }}</span><span>v{{ version }}</span></footer>

  <dialog ref="help" class="help-dialog" @cancel="updateState === 'installing' && $event.preventDefault()">
    <h2>CertViewer <span class="muted">v{{ version }}</span></h2>
    <p>支持证书、CRL、TSQ / TSR / TST 和 PDF 时间戳。原文在本地计算摘要，在线操作需单独确认。</p>
    <p v-if="!updaterEnabled" class="muted">此构建未配置更新地址。</p>
    <p v-if="updateState === 'checking'" role="status">正在检查更新…</p>
    <p v-if="updateState === 'current'" role="status">当前版本已是最新版。</p>
    <div v-if="update && updateState === 'available'" class="update-info">
      <h3>新版本 {{ update.version }}</h3>
      <pre v-if="update.body">{{ update.body }}</pre>
    </div>
    <div v-if="updateState === 'installing'" role="status" class="update-info">
      <p>正在下载或安装签名更新包…</p>
      <progress v-if="updateTotal" :max="updateTotal" :value="updateDownloaded" />
      <progress v-else />
    </div>
    <p v-if="updateState === 'restart'" role="status">更新已安装，重启即可使用。</p>
    <p v-if="updateMessage" class="caution" role="alert">{{ updateMessage }}</p>
    <div class="dialog-actions">
      <button v-if="updateState === 'available'" class="primary" type="button" @click="installUpdate">下载并安装</button>
      <button v-else-if="updateState === 'restart'" class="primary" type="button" @click="restartApp">重新启动</button>
      <button v-else-if="updaterEnabled" type="button" @click="checkUpdates"
        :disabled="updateState === 'checking' || updateState === 'installing'">检查更新</button>
      <button type="button" @click="help?.close()" :disabled="updateState === 'installing'">关闭</button>
    </div>
  </dialog>
</template>
