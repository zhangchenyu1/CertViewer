import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { assemblePreview, assembleRelease, buildConfiguration } from './release.mjs'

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

test('预览版需要三端安装包，生成校验值及验收链接', async () => {
  const output = await mkdtemp(join(tmpdir(), 'certviewer-preview-'))
  const settings = { output, version: '0.1.0', tag: 'v0.1.0-preview.1', repository: 'example/CertViewer', verificationRun: '12345' }
  try {
    const installers = [
      'CertViewer-0.1.0-linux-x64.AppImage', 'CertViewer-0.1.0-macOS-universal.dmg', 'CertViewer-0.1.0-windows-x64.exe',
    ]
    for (const name of installers.slice(0, -1)) await writeFile(join(output, name), name)
    await assert.rejects(assemblePreview(settings), { code: 'ENOENT' })
    await writeFile(join(output, installers.at(-1)), 'installer')
    await assert.rejects(assemblePreview({ ...settings, tag: 'v0.1.0' }), /预览标签/)
    const { files, notes } = await assemblePreview(settings)
    assert.deepEqual(files, [...installers, 'SHA256SUMS.txt'])
    assert.match(notes, /\/actions\/runs\/12345/)
    const checksums = (await readFile(join(output, 'SHA256SUMS.txt'), 'utf8')).trim().split('\n')
    assert.deepEqual(checksums.map(line => line.slice(66)), installers)
    await assert.rejects(readFile(join(output, 'latest.json')), { code: 'ENOENT' })
  } finally {
    await rm(output, { recursive: true })
  }
})
