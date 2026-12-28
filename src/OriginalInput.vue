<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { open } from '@tauri-apps/plugin-dialog'
import { invoke } from '@tauri-apps/api/core'
import type { Evidence } from './stamp'

const props = defineProps<{ algorithm: string; expected?: string }>()
const emit = defineEmits<{ changed: [value: Evidence | undefined] }>()
const modes = { text: '输入文本', file: '选择文件', hex: 'Hex 摘要', base64: 'Base64 摘要' }
const mode = ref<keyof typeof modes>('text')
const value = ref('')
const error = ref('')
const busy = ref(false)
const byteCount = computed(() => new TextEncoder().encode(value.value).length)
let revision = 0

// 算法、文件、内容变化时立即撤销旧结论，异步旧结果不能覆盖新输入。
watch([value, mode, () => props.algorithm], () => {
  revision++
  emit('changed', undefined)
  error.value = ''
}, { flush: 'sync' })

function switchMode(key: keyof typeof modes) {
  if (mode.value !== key) {
    mode.value = key
    value.value = ''
  }
}

async function choose() {
  try {
    const path = await open({ multiple: false })
    if (path) {
      value.value = path
      await compute()
    }
  } catch (e) { error.value = String(e) }
}

async function compute() {
  const current = revision
  busy.value = true
  error.value = ''
  emit('changed', undefined)
  try {
    const hash = await invoke<string>('digest_original', {
      algorithm: props.algorithm, source: { kind: mode.value, value: value.value },
    })
    if (current === revision) emit('changed', { hash, algorithm: props.algorithm, kind: modes[mode.value] })
  } catch (e) {
    if (current === revision) error.value = String(e)
  } finally { busy.value = false }
}
</script>

<template>
  <div class="ts-input">
    <div class="ts-row">
      <div class="ts-options" role="group" aria-label="原文来源">
        <button v-for="(label,key) in modes" :key="key" :aria-pressed="mode === key" :disabled="busy"
          type="button" @click="switchMode(key)">{{ label }}</button>
      </div>
      <small v-if="mode === 'text'">UTF-8 · {{ byteCount }} 字节</small>
    </div>
    <div class="ts-row">
      <template v-if="mode === 'file'">
        <button :disabled="busy" @click="choose">选择原文文件…</button>
        <small class="ts-grow">{{ value.split(/[\\/]/).pop() || '仅在本机计算摘要，支持大文件' }}</small>
      </template>
      <textarea v-else v-model="value" class="ts-grow" :aria-label="modes[mode]" rows="2" :spellcheck="false"
        :placeholder="mode === 'text' ? '输入原文，空格和换行会影响摘要' : '粘贴已有的 ' + algorithm + ' 摘要'" />
      <button type="button" class="primary" :disabled="busy || (mode !== 'text' && !value)" @click="compute">
        {{ busy ? '计算中…' : expected ? '核对原文' : '计算摘要' }}
      </button>
    </div>
    <p v-if="error" class="caution" role="alert">{{ error }}</p>
  </div>
</template>
