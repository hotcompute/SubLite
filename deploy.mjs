import {execFileSync} from 'node:child_process'
import {existsSync,writeFileSync,readFileSync,mkdirSync,copyFileSync} from 'node:fs'
import {createInterface} from 'node:readline/promises'
const cli=(...args)=>execFileSync('wrangler',args,{stdio:'inherit'})
const prompt=createInterface({input:process.stdin,output:process.stdout})
const ask=async(label,re)=>{
 const answer=(await prompt.question(label+'：')).trim()
 if(!re.test(answer))throw Error('输入格式无效，请重新执行 npm run cf')
 return answer
}
try{
 mkdirSync('public',{recursive:true})
 copyFileSync('SubLite.html','public/SubLite.html')
 if(!existsSync('wrangler.json')){
  const host=await ask('已由 Access 保护的面板域名',/^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/)
  const team=await ask('Access 团队名前缀',/^[a-z0-9-]+$/)
  const aud=await ask('Access 应用 AUD',/^[a-zA-Z0-9_-]{20,256}$/)
  const email=await ask('唯一管理员邮箱',/^[^\s@]+@[^\s@]+\.[^\s@]+$/)
  const id=await ask('sublite-audit 数据库 UUID',/^[0-9a-fA-F-]{36}$/)
  const config={name:'sublite-panel',main:'worker.mjs',compatibility_date:'2025-11-01',workers_dev:false,preview_urls:false,
   routes:[{pattern:host,custom_domain:true}],
   assets:{directory:'./public',binding:'ASSETS',run_worker_first:true,html_handling:'none'},
   vars:{PANEL_HOST:host,ACCESS_TEAM:team,ACCESS_AUD:aud,ADMIN_EMAIL:email},
   d1_databases:[{binding:'DB',database_name:'sublite-audit',database_id:id}],triggers:{crons:['15 3 * * *']}}
  writeFileSync('wrangler.json',JSON.stringify(config,null,2),{mode:0o600,flag:'wx'})
 }
 const cfg=JSON.parse(readFileSync('wrangler.json','utf8'))
 console.log('管理域名',cfg.vars.PANEL_HOST)
 cli('d1','execute','sublite-audit','--remote','--file=schema.sql','--yes')
 cli('deploy')
}finally{prompt.close()}
