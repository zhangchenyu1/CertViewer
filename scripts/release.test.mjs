import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { assembleRelease, buildConfiguration } from './release.mjs'

test('发布配置使用正式渠道和独立的更新公钥', () => {
  const config = buildConfiguration({ repository: 'example/CertViewer', publicKey: 'dGVzdA==' })
  assert.equal(config.bundle.createUpdaterArtifacts, true)
  assert.deepEqual(config.plugins.updater.endpoints, ['https://github.com/example/CertViewer/releases/latest/download/latest.json'])
  assert.throws(() => buildConfiguration({ repository: 'example/CertViewer', publicKey: '' }), /TAURI_UPDATER_PUBLIC_KEY/)
})

test('三平台资产齐全后才生成清单，两种 macOS 架构指向同一个更新包', async () => {
  const output = await mkdtemp(join(tmpdir(), 'certviewer-manifest-'))
  const settings = { output, version: '0.1.0', tag: 'v0.1.0', repository: 'example/CertViewer', publishedAt: '2026-11-27T00:00:00Z', changes: '修复证书字段显示' }
  try {
    for (const name of ['windows-x64.exe', 'macOS-universal.dmg', 'macOS-universal.app.tar.gz', 'linux-x64.AppImage']) {
      await writeFile(join(output, 'CertViewer-0.1.0-' + name), name)
      if (!name.endsWith('.dmg')) {
        await writeFile(join(output, 'CertViewer-0.1.0-' + name + '.sig'), 'signature-' + name)
      }
    }
    await assert.rejects(assembleRelease({ ...settings, tag: 'v0.1.1' }), /发布标签/)
    const notes = await assembleRelease(settings)
    const manifest = JSON.parse(await readFile(join(output, 'latest.json'), 'utf8'))
    assert.equal(manifest.version, '0.1.0')
    assert.equal(manifest.notes, settings.changes)
    assert.deepEqual(manifest.platforms['darwin-aarch64'], manifest.platforms['darwin-x86_64'])
    assert.match(manifest.platforms['darwin-aarch64'].url, /\.app\.tar\.gz$/)
    assert.match(manifest.platforms['windows-x86_64'].url, /\.exe$/)
    assert.match(manifest.platforms['linux-x86_64'].url, /\.AppImage$/)
    assert.match(notes, /macOS-universal\.dmg/)
    assert.match(await readFile(join(output, 'SHA256SUMS.txt'), 'utf8'), /^[a-f0-9]{64}  latest\.json$/m)
    await rm(join(output, 'CertViewer-0.1.0-linux-x64.AppImage.sig'))
    await assert.rejects(assembleRelease(settings), { code: 'ENOENT' })
  } finally {
    await rm(output, { recursive: true })
  }
})
