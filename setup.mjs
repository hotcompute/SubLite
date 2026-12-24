import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {existsSync} from 'node:fs'
process.chdir(fileURLToPath(new URL('.',import.meta.url)))
if(+process.versions.node.split('.')[0]<24)throw Error('请先安装 Node.js 24 或更新版本：https://nodejs.org/')
if(!existsSync('package-lock.json'))throw Error('请下载完整的 SubLite 仓库')
const npm=process.platform==='win32'?'npm.cmd':'npm'
console.log('1/3 安装锁定版本的依赖')
execFileSync(npm,['ci','--include=dev','--ignore-scripts','--no-fund','--no-audit'],{stdio:'inherit',shell:process.platform==='win32'})
console.log('2/3 构建并验证项目')
execFileSync(process.execPath,['build.mjs'],{stdio:'inherit'})
execFileSync(process.execPath,['--test','server.test.mjs','cloud.test.mjs'],{stdio:'inherit'})
console.log('3/3 配置 Cloudflare')
await import('./deploy.mjs')
