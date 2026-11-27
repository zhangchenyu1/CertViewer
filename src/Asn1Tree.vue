<script setup lang="ts">
import type { Asn1Node } from './model'

defineProps<{ node: Asn1Node; depth: number }>()
const emit = defineEmits<{ locate: [offset: number] }>()
</script>

<template>
  <details v-if="node.children.length" class="asn-node" :open="depth < 2">
    <summary>
      <strong>{{ node.label }}</strong>
      <code>0x{{ node.offset.toString(16).toUpperCase() }}</code>
      <span>{{ node.contentBytes }} B</span>
      <button type="button" class="text-button" @click.prevent="emit('locate', node.offset)">定位</button>
    </summary>
    <div class="asn-children">
      <Asn1Tree v-for="child in node.children" :key="child.offset" :node="child"
        :depth="depth + 1" @locate="emit('locate', $event)" />
    </div>
  </details>
  <div v-else class="asn-leaf">
    <strong>{{ node.label }}</strong>
    <code>0x{{ node.offset.toString(16).toUpperCase() }}</code>
    <span>{{ node.contentBytes }} B</span>
    <code v-if="node.preview" class="asn-preview">{{ node.preview }}</code>
    <button type="button" class="text-button" @click="emit('locate', node.offset)">定位</button>
  </div>
</template>
