import {existsSync,writeFileSync,readFileSync} from 'node:fs'
import {createInterface} from 'node:readline/promises'
import {authorize,client,config,publish} from './release.mjs'

const cf=client(authorize())
const prompt=createInterface({input:process.stdin,output:process.stdout})
const ask=async(label,re,def='')=>{
 const answer=(await prompt.question(label+(def?' ['+def+']':'')+'：')).trim()||def
 if(!re.test(answer))throw Error('输入无效，已停止。')
 return answer
}
try{
 const saved=existsSync('wrangler.json')?JSON.parse(readFileSync('wrangler.json','utf8')):null
 let account=saved?.account_id||process.env.CLOUDFLARE_ACCOUNT_ID
 if(!account){
 const accounts=await cf('/accounts')
 if(accounts.length===1)account=accounts[0].id
 else{accounts.forEach((a,i)=>console.log(i+1,a.name));account=accounts[Number(await ask('选择账号序号',/^\d+$/))-1]?.id}
 }
 if(!/^[a-f0-9]{32}$/.test(account||''))throw Error('未选中 Cloudflare 账号')
 const base='/accounts/'+account
 const existing=(await cf(base+'/workers/scripts')).find(s=>s.id==='sublite-panel')
 let vars=saved?.vars,id=saved?.d1_databases?.[0]?.database_id
 if(existing){
 const bindings=(await cf(base+'/workers/scripts/sublite-panel/settings')).bindings
 if(!bindings.some(x=>x.name==='DATA_KEY')||!bindings.some(x=>x.name==='SUB_HOST'))throw Error('已存在同名 Worker，停止覆盖。')
 const remote=Object.fromEntries(bindings.filter(x=>x.type==='plain_text').map(x=>[x.name,x.text]))
 vars=saved?{...vars,SUB_BACKUP_HOST:remote.SUB_BACKUP_HOST}:remote
 if(!saved)id=bindings.find(x=>x.name==='DB')?.id
 }
 if(!existing&&saved)throw Error('找不到原 Worker，无法安全重建原密钥。请先检查账号。')
 const domainPattern=/^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/
 const zone=saved?.routes?.[0]?.zone_name||vars?.PANEL_HOST.split('.').slice(1).join('.')||await ask('Cloudflare 托管的根域名',domainPattern)
 const zones=await cf('/zones?name='+encodeURIComponent(zone))
 const z=zones.find(z=>z.name===zone&&z.account.id===account&&z.status==='active')
 if(!z)throw Error('域名未激活或账号不符')
 const host=vars?.PANEL_HOST||'panel.'+zone,sub=vars?.SUB_HOST||'sub.'+zone
 if(!host.endsWith('.'+zone)||!sub.endsWith('.'+zone)||host===sub)throw Error('域名配置错误')
 console.log('账号',account,'管理域名',host,'订阅域名',sub)
 if(!vars)console.log('先在 https://dash.cloudflare.com/'+account+'/one/access-controls/apps 添加自托管应用，保护 '+host+' 的所有路径，仅允许本人邮箱。')
 const team=vars?.ACCESS_TEAM||await ask('Access 团队名前缀',/^[a-z0-9-]+$/)
 const aud=vars?.ACCESS_AUD||await ask('Access 应用 AUD',/^[0-9a-f]{64}$/i)
 const email=vars?.ADMIN_EMAIL||await ask('管理员邮箱',/^[^\s@]+@[^\s@]+\.[^\s@]+$/)
 if(!saved||!process.argv.includes('--yes'))await ask(existing?'输入 UPDATE 更新现有 SubLite 并保留密钥':'确认已配置 Access 且两个域名未占用，输入 CREATE 创建服务',existing?/^UPDATE$/:/^CREATE$/)
 const dbs=await cf(base+'/d1/database?name=sublite-audit')
 const db=dbs.find(x=>x.name==='sublite-audit')
 if(existing&&(!db||db.uuid!==id))throw Error('原数据库与绑定不匹配')
 if(!existing&&db)throw Error('同名数据库已存在，拒绝覆盖。')
 if(!db)id=(await cf(base+'/d1/database','POST',{name:'sublite-audit'})).uuid
 const cfg=config({account,zone,host,sub,backup:vars?.SUB_BACKUP_HOST,team,aud,email,id})
 await publish(cf,cfg,z.id,!!existing)
 writeFileSync('wrangler.json',JSON.stringify(cfg,null,2),{mode:0o600})
}finally{prompt.close()}
