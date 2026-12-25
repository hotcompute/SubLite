import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash,randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {request} from 'node:http'
test('panel script and CSP hash',()=>{
 const html=readFileSync(new URL('./SubLite.html',import.meta.url),'utf8')
 const script=html.split('<script>')[1].split('</script>')[0]
 new Function(script)
 assert.ok(html.includes("script-src 'sha256-"+createHash('sha256').update(script).digest('base64')+"'"))
})
test('VPS login, audit, logout',async t=>{
 const pw=randomBytes(24).toString('hex')
 Object.assign(process.env,{PANEL_HOST:'panel.example.com',ADMIN_HASH:createHash('sha256').update(pw).digest('hex'),SUBLITE_TEST:'1',AUDIT_DB:':memory:'})
 const {server}=await import('./server.mjs')
 await new Promise(r=>server.listen(0,'127.0.0.1',r))
 t.after(()=>server.close())
 const req=(path,body,cookie='')=>new Promise((resolve,reject)=>{
 const r=request({hostname:'127.0.0.1',port:server.address().port,path,method:body===undefined?'GET':'POST',headers:{host:process.env.PANEL_HOST,'x-forwarded-proto':'https',origin:'https://panel.example.com','content-type':'application/x-www-form-urlencoded','sec-fetch-site':'same-origin','x-sublite-ui':'1',cookie}},res=>{let text='';res.on('data',x=>text+=x);res.on('end',()=>resolve({code:res.statusCode,text,headers:res.headers}))})
 r.on('error',reject);r.end(body)
 })
 assert.match((await req('/')).text,/管理员密码/)
 assert.equal((await req('/api/audit')).code,403)
 assert.equal((await req('/login','password=incorrect')).code,401)
 const signed=await req('/login','password='+pw)
 assert.equal(signed.code,303)
 const cookie=signed.headers['set-cookie'][0].split(';')[0]
 assert.match((await req('/',undefined,cookie)).text,/添加你的第一个订阅或节点/)
 assert.deepEqual(JSON.parse((await req('/api/audit',undefined,cookie)).text).map(x=>x.outcome),['allowed','denied'])
 assert.equal((await req('/logout','',cookie)).code,303)
 assert.equal((await req('/api/audit',undefined,cookie)).code,403)
})
test('fresh state contains no imported records or fabricated links',()=>{
 const html=readFileSync(new URL('./SubLite.html',import.meta.url),'utf8')
 assert.match(html,/sources=\[\],nodes=\[\]/)
 assert.match(html,/subs=\[\]/)
 assert.doesNotMatch(html,/example\.invalid|模拟|演示|Aurora Cloud|SkyLink|Blue Ocean/)
})

test('TLS provenance, safe filtering and client-specific VLESS export',async()=>{
 const {format,supported}=await import('./formats.mjs')
 const {parseFeed}=await import('./state.mjs')
 const url='vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&allowInsecure=1&flow=xtls-rprx-vision'
 const nodes=[{name:'香港',url},{name:'官网 示例',url:'trojan://abc@example.com:443'},{name:'东京',url:'trojan://xyz@example.com:443'}]
 const run=(fmt,opts={})=>format({nodes,sources:[]},{src:'全部',...opts},fmt)
 for(const fmt of supported){
  const r=run(fmt)
  assert.equal(r.exported,2,fmt)
  if(fmt==="Quantumult X") assert.match(r.body,/vless-flow=xtls-rprx-vision/)
  if(["Surge","Shadowrocket","Loon"].includes(fmt)) assert.match(r.body,/flow=xtls-rprx-vision/)
  assert.equal(r.skipped,1)
  assert.match(r.warnings.join(' '),/跳过证书验证/)
  assert.equal(run(fmt,{strictTLS:true}).exported,1)
  assert.equal(run(fmt,{filterAds:false}).exported,3)
  if(['Mihomo / Clash','Stash','sing-box'].includes(fmt)){
   assert.match(r.body,/("(skip-cert-verify|insecure)":\s*true)/)
   assert.ok(parseFeed(r.body,'test').nodes.some(n=>n.url.includes('insecure=1')))
  }else if(fmt==='Xray'){
   assert.doesNotMatch(r.body,/allowInsecure/)
   assert.match(r.warnings.join(' '),/仍验证证书/)
  }else if(fmt==='Quantumult X')assert.match(r.body,/tls-verification=false/)
  else if(!['Base64','URI'].includes(fmt))assert.match(r.body,/skip-cert-verify=true/)
 }
})

async function runPanelTest(body){
 const {runInNewContext}=await import('node:vm')
 const html=readFileSync(new URL('./SubLite.html',import.meta.url),'utf8')
 const script=html.split('<script>')[1].split('</script>')[0].replace(/startPanel\(\)\s*$/,'')
 const env={assert,crypto,TextEncoder,TextDecoder,URL,URLSearchParams,atob,btoa,
   document:{querySelector(){return {}},addEventListener(){}},window:{addEventListener(){}}}
 return runInNewContext(script+'\n;'+body,env)
}

test('subscription recovery keeps identity and avoids occupied names',async()=>{
 await runPanelTest(`
 ;(async()=>{
   const original={name:'快速订阅 2',id:crypto.randomUUID(),ids:['missing'],enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
   const id=original.id
   subs=[original,{name:'快速订阅 1 ',enabled:false},{name:'我的组合 1'}]
   assert.equal(nextSubName('快速订阅',subs),'快速订阅 3')
   assert.equal(nextSubName('我的组合',subs),'我的组合 2')
   subs.splice(1,1)
   assert.equal(nextSubName('快速订阅',subs),'快速订阅 1')
   nodes=[{name:'新节点',type:'trojan',src:'手动',uid:'new',url:'trojan://test@example.org:443',ok:true}]
   const row=subscriptionRow(original,0).join('')
   assert.match(row,/无可用节点/)
   assert.match(row,/重新选择节点/)
   assert.ok(!row.includes('>导出<'))
   let submit
   go=i=>{page=i}
   modal=(title,body,save)=>{submit=save}
   rulePicker=()=>{}
   readRoutes=()=>[]
   reselect(0)
   assert.equal(page,2)
   assert.equal(mode,'live')
   assert.equal(chosen.size,0)
   assert.equal(original.ids[0],'missing')
   chosen.add('new')
   compose()
   submit({name:original.name,enabled:'on',fmt:'URI',rule:'仅节点',filterAds:'on'})
   assert.equal(original.id,id)
   assert.equal(subs.length,2)
   assert.equal(original.ids.join(),'new')
   assert.match(subscriptionRow(original,0).join(''),/>导出</)
   nodes[0].ok=false
   assert.match(subscriptionRow(original,0).join(''),/无可用节点/)
   nodes[0].ok=null
   sources=[{name:'手动',enabled:false}]
   assert.match(subscriptionRow(original,0).join(''),/无可用节点/)
   sources=[]
   nodes[0].name='官网 示例'
   assert.match(subscriptionRow(original,0).join(''),/无可用节点/)
   original.filterAds=false
   assert.match(subscriptionRow(original,0).join(''),/>导出</)
   nodes[0].name='新节点'
   page=3
   share=()=>{}
   preferred='Base64'
   await quick()
   assert.equal(subs[0].name,'快速订阅 1')
   const saved=subs[0].id
   await quick()
   assert.equal(subs.length,3)
   assert.equal(subs[0].id,saved)
 })()`)
})

test('preflight blocks empty quick exports and reuse before any save',()=>runPanelTest(`
(async()=>{
 let writes=0,shares=0,message=''
 persist=async()=>{writes++}
 share=()=>{shares++}
 toast=t=>{message=t}
 render=()=>{}
 nodes=[{name:'官网 示例',type:'trojan',src:'test',uid:'one',url:'trojan://test@example.org:443',ok:null}]
 chosen.add('one')
 for(page of [0,2]){
   for(preferred of formats){
     message=''
     await quick()
     assert.match(message,/过滤/)
     assert.equal(subs.length,0)
   }
 }
 assert.equal(writes,0)
 assert.equal(shares,0)
 nodes.push({...nodes[0],name:'日本',uid:'two',url:'trojan://other@example.org:443'})
 chosen.add('two')
 for(preferred of formats)await quick()
 assert.equal(writes,formats.length)
 assert.equal(shares,formats.length)
 nodes[1].name='剩余流量 0'
 await quick()
 assert.equal(shares,formats.length)
 assert.equal(writes,formats.length)
 assert.match(message,/过滤/)
})()`))

test('source, manual selection and edit validate the final subscription without mutating originals',()=>runPanelTest(`
(async()=>{
 let submit
 modal=(t,b,fn)=>{submit=fn}
 rulePicker=()=>{}
 readRoutes=()=>[]
 const fields=()=>({name:'组合',enabled:'on',src:'test',fmt:'URI',rule:'仅节点',filterAds:'on'})
 nodes=[{name:'官网 示例',type:'trojan',src:'test',uid:'one',url:'trojan://test@example.org:443?allowInsecure=1',ok:null}]
 chosen.add('one')
 for(const open of [()=>sub(),advanced,compose]){
   open()
   assert.throws(()=>submit(fields()),/过滤/)
   assert.equal(subs.length,0)
 }
 sub()
 submit({...fields(),filterAds:false})
 assert.equal(subs.length,1)
 const before=JSON.stringify(subs)
 sub(0)
 assert.throws(()=>submit(fields()),/过滤/)
 assert.equal(JSON.stringify(subs),before)
 nodes[0].name='测试'
 assert.throws(()=>submit({...fields(),strictTLS:'on'}),/严格模式/)
 assert.equal(JSON.stringify(subs),before)
 nodes[0].url='trojan://test@example.org:443?unsupportedOption=1'
 compose()
 assert.throws(()=>submit({...fields(),fmt:'Mihomo / Clash'}),/未映射参数/)
 assert.equal(chosen.size,1)
 assert.equal(JSON.stringify(subs),before)
 nodes[0].url='trojan://test@example.org:443'
 submit({...fields(),fmt:'Mihomo / Clash'})
 assert.equal(subs.length,2)
})()`))

test('inline edits preserve associations, URI names and subscription IDs',async()=>{
 await runPanelTest(`
 sources=[{name:'A'},{name:'B'}]
 nodes=SubLiteCodec.parseFeed('trojan://demo@hk.example.org:443#HK01','A').nodes
 const uid=nodes[0].uid
 subs=[{id:'unchanged',name:'One',src:'A',ids:[uid],rule:'My Template'}]
 rules.push('My Template')
 assert.throws(()=>rename('airport',0,' B '))
 assert.throws(()=>rename('sub',0,' '))
 rename('airport',0,'新机场')
 rename('node',0,'香港 01')
 rename('sub',0,'手机')
 rename('rule',3,'自定义')
 assert.equal(nodes[0].src,'新机场')
 assert.equal(subs[0].src,'新机场')
 assert.equal(subs[0].rule,'自定义')
 assert.equal(subs[0].id,'unchanged')
 assert.equal(SubLiteCodec.parseNode(nodes[0].url).name,'香港 01')
 replaceFeed(sources[0],'trojan://demo@hk.example.org:443#HK02',true)
 assert.equal(nodes[0].name,'香港 01')
 assert.equal(nodes[0].uid,uid)
 `)
})
