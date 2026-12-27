import yaml from 'yaml'
import { readFileSync, writeFileSync } from 'fs'

const pkg = JSON.parse(readFileSync('package.json', 'utf-8')) as {
  version: string
  proVersion?: string
}
let changelog = readFileSync('changelog.md', 'utf-8')
const version = pkg.proVersion?.trim() || pkg.version
const tag = process.env.RELEASE_TAG || version
const downloadUrl = `https://github.com/sundayzsy/SparklePro/releases/download/${tag}`
const latest = {
  version,
  tag,
  changelog
}

if (process.env.SKIP_CHANGELOG !== '1') {
  changelog += '\n### 下载地址：\n\n#### Windows 10/11 (x64)：\n\n'
  changelog += `- 安装版：[sparkle-pro-windows-${version}-x64-setup.exe](${downloadUrl}/sparkle-pro-windows-${version}-x64-setup.exe)\n`
  changelog += `- 便携版：[sparkle-pro-windows-${version}-x64-portable.7z](${downloadUrl}/sparkle-pro-windows-${version}-x64-portable.7z)\n`
}
writeFileSync('latest.yml', yaml.stringify(latest))
writeFileSync('changelog.md', changelog)
