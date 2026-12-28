import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// 在 Git Bash 中，PATH 首项经常是 MSYS Perl，不能为 MSVC 生成原生 OpenSSL 构建文件。
// 只为当前项目补上 Windows 默认路径。优先尊重显式指定的 Perl 与用户自己的 Cargo 配置。
if (process.platform === 'win32' && !process.env.OPENSSL_SRC_PERL && !process.env.PERL) {
  const perl = join(process.env.SystemDrive || 'C:', '/Strawberry/perl/bin/perl.exe')
  const cargo = fileURLToPath(new URL('../.cargo/', import.meta.url))
  const config = join(cargo, 'config.toml')
  if (existsSync(perl) && !existsSync(config) && !existsSync(join(cargo, 'config'))) {
    mkdirSync(cargo, { recursive: true })
    writeFileSync(config, '[env]\nOPENSSL_SRC_PERL = ' + JSON.stringify(perl) + '\n', { flag: 'wx' })
    console.log('Configured native Perl for OpenSSL in .cargo/config.toml')
  }
}
