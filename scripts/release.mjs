import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { copyFile, mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const targets = {
  'windows-x86_64': {
    label: 'Windows 11 x64', dir: 'nsis', suffix: '-setup.exe',
    installer: 'windows-x64.exe', keys: ['windows-x86_64'],
  },
  'darwin-universal': {
    label: 'macOS · Apple Silicon / Intel', dir: 'dmg', suffix: '.dmg',
    installer: 'macOS-universal.dmg', update: '.app.tar.gz',
    keys: ['darwin-aarch64', 'darwin-x86_64'],
  },
  'linux-x86_64': {
    label: 'Linux · Ubuntu x64', dir: 'appimage', suffix: '.AppImage',
    installer: 'linux-x64.AppImage', keys: ['linux-x86_64'],
  },
}

function requireTag(version, tag) {
  if (!/^\d+\.\d+\.\d+$/.test(version) || tag !== 'v' + version) {
    throw new Error('发布标签须与 package.json 的正式版本一致')
  }
}

function requireRepository(repository) {
  if (!/^[\w-]+\/[\w.-]+$/.test(repository ?? '')) {
    throw new Error('需指定 GitHub 仓库所有者和名称')
  }
}

function releaseUrl(repository) {
  return 'https://github.com/' + repository + '/releases'
}

function assetNames(target, version) {
  const prefix = 'CertViewer-' + version + '-'
  const installer = prefix + target.installer
  return { installer, update: target.update ? prefix + 'macOS-universal' + target.update : installer }
}

export function buildConfiguration({ repository, publicKey, thumbprint }) {
  requireRepository(repository)
  const key = publicKey?.trim()
  if (!key || !/^[A-Za-z0-9+/]+={0,2}$/.test(key)) {
    throw new Error('需要 TAURI_UPDATER_PUBLIC_KEY')
  }
  const bundle = { createUpdaterArtifacts: true }
  if (thumbprint) {
    if (!/^[0-9a-fA-F]{40}$/.test(thumbprint)) {
      throw new Error('Windows 代码签名证书指纹无效')
    }
    bundle.windows = {
      certificateThumbprint: thumbprint,
      digestAlgorithm: 'sha256',
      timestampUrl: 'http://timestamp.digicert.com',
      tsp: true,
    }
  }
  return {
    bundle,
    plugins: {
      updater: {
        pubkey: key,
        endpoints: [releaseUrl(repository) + '/latest/download/latest.json'],
        windows: { installMode: 'passive' },
      },
    },
  }
}

async function bundledFile(directory, suffix) {
  const files = (await readdir(directory)).filter(name => name.endsWith(suffix))
  if (files.length !== 1) {
    throw new Error(directory + ' 应有且只有一个 ' + suffix + ' 文件')
  }
  return join(directory, files[0])
}

export async function stagePackages({ platform, bundle, output, version, signed }) {
  const target = targets[platform]
  if (!target) throw new Error('未知发布平台 ' + platform)
  const names = assetNames(target, version)
  const installer = await bundledFile(join(bundle, target.dir), target.suffix)
  await mkdir(output, { recursive: true })
  await copyFile(installer, join(output, names.installer))
  if (!signed) return
  const updatePackage = target.update ? await bundledFile(join(bundle, 'macos'), target.update) : installer
  if (updatePackage !== installer) {
    await copyFile(updatePackage, join(output, names.update))
  }
  await copyFile(updatePackage + '.sig', join(output, names.update + '.sig'))
}

async function checksum(path) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(path)) hash.update(chunk)
  return hash.digest('hex') + '  ' + basename(path)
}

export async function assembleRelease({ output, version, tag, repository, publishedAt, changes }) {
  requireTag(version, tag)
  requireRepository(repository)
  if (!changes?.trim()) throw new Error('缺少当前版本的变更说明')
  const platforms = {}
  const files = new Set()
  const base = releaseUrl(repository) + '/download/' + tag + '/'
  const rows = []
  for (const target of Object.values(targets)) {
    const { installer, update } = assetNames(target, version)
    const signatureFile = update + '.sig'
    const signature = (await readFile(join(output, signatureFile), 'utf8')).trim()
    if (!signature) throw new Error(signatureFile + ' 为空')
    for (const key of target.keys) {
      platforms[key] = { url: base + encodeURIComponent(update), signature }
    }
    files.add(installer).add(update).add(signatureFile)
    rows.push('- [' + target.label + '](' + base + encodeURIComponent(installer) + ')')
  }
  const notes = [
    '## 下载和安装',
    '',
    ...rows,
    '',
    'Windows 双击安装，macOS 将应用拖入「应用程序」，Linux 赋予 AppImage 执行权限后运行。',
    '',
    '离线升级可使用同一安装包。在线升级从应用的「帮助 → 检查更新」进入。',
    '',
    '## 变更',
    '',
    changes.trim(),
  ].join('\n') + '\n'
  const checksums = []
  for (const file of [...files].sort()) checksums.push(await checksum(join(output, file)))
  const manifest = { version, pub_date: publishedAt, notes: changes.trim(), platforms }
  const manifestPath = join(output, 'latest.json')
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n')
  checksums.push(await checksum(manifestPath))
  await writeFile(join(output, 'SHA256SUMS.txt'), checksums.join('\n') + '\n')
  return notes
}

async function main() {
  const [command, ...args] = process.argv.slice(2)
  const { version } = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  const { GITHUB_REPOSITORY: repository, GITHUB_REF_NAME: tag, TAURI_UPDATER_PUBLIC_KEY: publicKey,
    WINDOWS_CERTIFICATE_THUMBPRINT: thumbprint } = process.env
  switch (command) {
    case 'config': {
      requireTag(version, tag)
      const config = buildConfiguration({ repository, publicKey, thumbprint })
      await mkdir(dirname(args[0]), { recursive: true })
      await writeFile(args[0], JSON.stringify(config, null, 2) + '\n')
      break
    }
    case 'stage': {
      const [platform, bundle, output, mode] = args
      await stagePackages({ platform, bundle, output, version, signed: mode === 'signed' })
      break
    }
    case 'assemble': {
      const changelog = await readFile(new URL('../CHANGELOG.md', import.meta.url), 'utf8')
      const sections = changelog.replaceAll('\r\n', '\n').split(/^## /m)
      const changes = sections.find(section => section.startsWith(version + '\n'))?.slice(version.length)
      const notes = await assembleRelease({
        output: args[0], version, tag, repository, publishedAt: new Date().toISOString(), changes,
      })
      await writeFile(args[1], notes)
      break
    }
    default:
      throw new Error('用法：release.mjs config <覆盖配置> | stage <平台> <bundle> <输出目录> <signed|preview> | assemble <输出目录> <发布说明>')
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main()
}
