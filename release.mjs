import {readFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {backupSubscriptionHost} from './distribution.mjs'

export function authorize(){
 const wrangler=(args,stdio='pipe')=>execFileSync(process.execPath,['node_modules/wrangler/bin/wrangler.js',...args],{encoding:'utf8',stdio,env:{...process.env,WRANGLER_HIDE_BANNER:'true',WRANGLER_SEND_METRICS:'false'}})
 const get=()=>JSON.parse(wrangler(['auth','token','--json'],['ignore','pipe','ignore'])).token
 if(process.env.CLOUDFLARE_API_TOKEN)return process.env.CLOUDFLARE_API_TOKEN
 try{const t=get();if(t)return t}catch{}
 wrangler(['login','--scopes','account:read','user:read','workers_scripts:write','workers_routes:write','d1:write','zone:read'],'inherit')
 return get()
}
export function client(token){
 if(!token)throw Error('请先登录 Cloudflare')
 return async function request(path,method='GET',body){
 const multi=body instanceof FormData
 const res=await fetch('https://api.cloudflare.com/client/v4'+path,{method,signal:AbortSignal.timeout(60000),redirect:'error',headers:{Authorization:'Bearer '+token,...(multi?{}:{'content-type':'application/json'})},body:multi?body:JSON.stringify(body)})
 const result=await res.json()
 if(!res.ok||!result.success)throw Error('Cloudflare '+res.status+' '+(result.errors||[]).map(e=>e.code+' '+e.message.slice(0,180)).join(' '))
 return result.result
 }
}
export function config({account,zone,host,sub,backup,team,aud,email,id}){
 const vars={PANEL_HOST:host,SUB_HOST:sub,ACCESS_TEAM:team,ACCESS_AUD:aud,ADMIN_EMAIL:email}
 if(backup){
  vars.SUB_BACKUP_HOST=backup
  if(!backupSubscriptionHost(vars))throw Error('备用订阅域名无效')
 }
 const routes=[host,sub,...(backup?.endsWith('.'+zone)?[backup]:[])].map(pattern=>({pattern,custom_domain:true,zone_name:zone}))
 return {account_id:account,name:'sublite-panel',main:'public/bundle.mjs',compatibility_date:'2026-01-01',workers_dev:false,preview_urls:false,observability:{enabled:false},routes,vars,d1_databases:[{binding:'DB',database_name:'sublite-audit',database_id:id}],triggers:{crons:['0 * * * *']},ratelimits:[{name:'SUB_LIMIT',namespace_id:'71284',simple:{limit:60,period:60}}]}
}
export async function publish(cf,cfg,zoneID,existing){
 const account='/accounts/'+cfg.account_id,base=account+'/workers',script=base+'/scripts/'+cfg.name
 const id=cfg.d1_databases[0].database_id
 const domainList=await cf(base+'/domains')
 const backup=cfg.vars.SUB_BACKUP_HOST
 if(backup&&!cfg.routes.some(r=>r.pattern===backup)&&!domainList.some(d=>d.hostname===backup&&d.service===cfg.name))
  throw Error('请先在 Cloudflare 手动绑定备用订阅域名')
 for(const {pattern} of cfg.routes){
 if(domainList.some(d=>d.hostname===pattern&&d.service!==cfg.name))throw Error('域名已绑定其他 Worker：'+pattern)
 }
 if(existing){
 const before=(await cf(script+'/settings')).bindings
 for(const [name,text] of Object.entries(cfg.vars)){
 if(!before.some(x=>x.name===name&&x.text===text))throw Error('远端身份配置不同，停止覆盖：'+name)
 }
 if(!before.some(x=>x.name==='DATA_KEY'&&x.type==='secret_text')||!before.some(x=>x.name==='DB'&&(x.id===id||x.database_id===id)))throw Error('数据库或密钥绑定不一致，停止部署')
 }
 for(const sql of readFileSync('schema.sql','utf8').split(';').map(x=>x.trim()).filter(Boolean)){
 const result=await cf(account+'/d1/database/'+id+'/query','POST',{sql})
 if(!result.every(x=>x.success))throw Error('数据库初始化失败')
 }
 const bindings=Object.entries(cfg.vars).map(([name,text])=>({name,type:'plain_text',text}))
 bindings.push({type:'d1',name:'DB',id},...cfg.ratelimits.map(x=>({...x,type:'ratelimit'})))
 if(!existing)bindings.push({type:'secret_text',name:'DATA_KEY',text:randomBytes(32).toString('hex')})
 const metadata={main_module:'worker.mjs',compatibility_date:cfg.compatibility_date,bindings,observability:{enabled:false},...(existing?{keep_bindings:['secret_text']}:{})}
 const form=new FormData()
 form.append('metadata',new Blob([JSON.stringify(metadata)],{type:'application/json'}),'metadata.json')
 form.append('worker.mjs',new Blob([readFileSync('public/bundle.mjs')],{type:'application/javascript+module'}),'worker.mjs')
 const deployed=await cf(script,'PUT',form)
 console.log('Worker 版本',deployed.deployment_id)
 await cf(script+'/subdomain','POST',{enabled:false,previews_enabled:false})
 await cf(script+'/schedules','PUT',cfg.triggers.crons.map(cron=>({cron})))
 for(const {pattern:hostname} of cfg.routes){
 if(!domainList.some(d=>d.hostname===hostname&&d.service===cfg.name))await cf(base+'/domains','PUT',{environment:'production',hostname,service:cfg.name,zone_id:zoneID})
 }
 const active=await cf(script+'/settings')
 if(!active.bindings.some(b=>b.name==='DATA_KEY'&&b.type==='secret_text'))throw Error('未检测到加密密钥')
 const routes=await cf(base+'/domains')
 if(!cfg.routes.every(r=>routes.some(d=>d.hostname===r.pattern&&d.service===cfg.name)))throw Error('域名未就绪')
 const dev=await cf(script+'/subdomain')
 if(dev.enabled||dev.previews_enabled)throw Error('预览入口尚未关闭')
 console.log('触发计划',JSON.stringify((await cf(script+'/schedules')).schedules.map(s=>s.cron)))
 console.log('管理地址 https://'+cfg.vars.PANEL_HOST+' 拷贝订阅时使用面板内的完整链接。')
}
