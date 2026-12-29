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
 assert.doesNotMatch(html,/speed\.cloudflare\.com|客户端检测|function probe\(/)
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

async function runModalPanelTest(body){
 const {runInNewContext}=await import('node:vm')
 const html=readFileSync(new URL('./SubLite.html',import.meta.url),'utf8')
 const script=html.split('<script>')[1].split('</script>')[0].replace(/startPanel\(\)\s*$/,'')
 const form={},err={}
 const dialog={open:true,querySelector(s){return s==='form'?form:null},showModal(){this.open=true},close(){this.open=false}}
 const listeners={}
 let asideOpen=false
 const aside={classList:{contains:c=>c==='open'&&asideOpen,add:c=>{if(c==='open')asideOpen=true},remove:c=>{if(c==='open')asideOpen=false}}}
 const nodes={}
 const get=s=>s==='dialog'?dialog:s==='#err'?err:s==='aside'?aside:(nodes[s]??={})
 const env={assert,crypto,TextEncoder,TextDecoder,URL,URLSearchParams,atob,btoa,Blob,FormData:class{constructor(t){return Object.entries(t)}},
   setTimeout,clearTimeout,form,dialog,err,listeners,aside,
   submit:values=>form.onsubmit({preventDefault(){},target:values}),
   document:{querySelector:get,addEventListener(type,fn){(listeners[type]??=[]).push(fn)}},window:{addEventListener(){}}}
 return runInNewContext(script+'\n;'+body,env)
}

test('distribution settings validate URLs, persist independently, and roll back on save failure',()=>runModalPanelTest(`
(async()=>{
 cloud=true
 backupHost='alternate.example.org'
 const original={id:crypto.randomUUID(),name:'Existing',src:'全部',rule:'智能分流',fmt:'Mihomo / Clash',enabled:true,
  devices:[{id:crypto.randomUUID(),name:'Existing device'}]}
 subs=[original]
 const before=JSON.stringify(original)
 const fixture={domestic:'https://mirror.example.org/release/v1', 'resource-parser':'https://script.example.org/loon.js'}
 go=()=>{};toast=()=>{}
 editDistribution()
 assert.match(dialog.innerHTML,/alternate\.example\.org/)
 assert.match(dialog.innerHTML,/自定义解析地址/)
 await submit({custom:'https://host.example.org/rules?secret=x'})
 assert.match(err.textContent,/HTTPS 地址/)
 assert.equal(distribution,undefined)
 persist=async()=>{throw Error('save failed')}
 await submit(fixture)
 assert.equal(err.textContent,'save failed')
 assert.equal(distribution,undefined)
 persist=async()=>{}
 await submit(fixture)
 assert.equal(snapshot().distribution.domestic,'https://mirror.example.org/release/v1/')
 assert.equal(snapshot().distribution['resource-parser'],'https://script.example.org/loon.js')
 assert.equal(JSON.stringify(subs[0]),before)
})()`))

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
   assert.equal(SubLiteCodec.selectNodes({nodes,sources},original,false).nodes.length,1)
   assert.match(subscriptionRow(original,0).join(''),/>导出</)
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

test('cloud quick generation uses one save response and changes export format locally',()=>runModalPanelTest(`
(async()=>{
 cloud=true;page=0;toast=()=>{};render=()=>{};note=()=>{}
 const calls=[]
 callAPI=async(action,input)=>{
  calls.push(action)
  assert.equal(action,'state')
  assert.equal(input.linkFor.id,input.state.subs[0].id)
  assert.equal(input.state.catalog.length,0)
  return {revision:1,link:'https://sub.example.com/s/example'}
 }
 nodes=[{name:'香港',type:'trojan',src:'test',uid:'one',url:'trojan://test@example.org:443',ok:null}]
 const choice=$('dialog select[name=fmt]')
 choice.value='Mihomo / Clash'
 choice.isConnected=true
 $('#privateLink').style={}
 $('#manual').remove=()=>{}
 await quick()
 await Promise.resolve()
 assert.equal(calls.join(','),'state')
 assert.equal(new URL($('#privateLink').textContent).searchParams.get('fmt'),'Mihomo / Clash')
 let file
 download=(name,body)=>{file={name,body}}
 $('#dl').onclick()
 assert.equal(file.name,'SubLite.yaml')
 assert.match(file.body,/mixed-port: 7890/)
 assert.match(file.body,/chatgpt.com/)
 choice.value='Stash'
 await choice.onchange()
 assert.equal(new URL($('#privateLink').textContent).searchParams.get('fmt'),'Stash')
 assert.equal(calls.join(','),'state')
 $('#dl').onclick()
 assert.doesNotMatch(file.body,/mixed-port:/)
 choice.value='shadowrocket-nodes'
 await choice.onchange()
 assert.equal(new URL($('#privateLink').textContent).searchParams.get('fmt'),'Base64')
 assert.match($('#desc').textContent,/Subscribe/)
 $('#dl').onclick()
 assert.equal(file.name,'SubLite.txt')
 choice.value='Shadowrocket'
 await choice.onchange()
 assert.equal(new URL($('#privateLink').textContent).searchParams.get('fmt'),'Shadowrocket')
 $('#dl').onclick()
 assert.equal(file.name,'SubLite.conf')
 choice.value='auto'
 await choice.onchange()
 assert.equal(new URL($('#privateLink').textContent).searchParams.get('fmt'),'auto')
 assert.equal($('#dl').hidden,true)
 assert.equal($('#copy').disabled,false)
 assert.equal(subs[0].fmt,'Mihomo / Clash')
 assert.equal(calls.join(','),'state')
 choice.value='Mihomo / Clash'
 await quick()
 assert.equal($('#dl').hidden,false)
 assert.equal(calls.join(','),'state')
 assert.equal(subs.length,1)
 preferred='Shadowrocket'
 choice.value='shadowrocket-nodes'
 await quick()
 assert.match(dialog.innerHTML,/value="shadowrocket-nodes" selected/)
 assert.equal(new URL($('#privateLink').textContent).searchParams.get('fmt'),'Base64')
 assert.equal(calls.join(','),'state,state')
})()`))

test('panel dispatches import and per-client policy actions after retiring the old controls',()=>runModalPanelTest(`
 const called=[]
 importNodes=()=>called.push('import')
 editClientPolicy=index=>called.push('policy:'+index)
 for(const action of ['importNodes()','editClientPolicy(2)']){
  const button={dataset:{click:action},closest:()=>null}
  const target={closest:selector=>selector==='[data-click]'?button:null}
  for(const listener of listeners.click)listener({target,preventDefault(){}})
 }
 assert.equal(called.join(','),'import,policy:2')
`))

test('saving Mihomo rules preserves another format’s rule bindings and template',()=>runPanelTest(`
 const item={fmt:'sing-box',rule:'全局代理',external:[defaults('sing-box')[0],defaults('Mihomo / Clash')[0]]}
 const edit=bindRules(item,'Mihomo / Clash','智能分流',defaults('Mihomo / Clash'))
 assert.equal(edit.rulesByFormat['sing-box'],'全局代理')
 assert.equal(edit.rulesByFormat['Mihomo / Clash'],'智能分流')
 assert.equal(edit.external.filter(e=>e.id.startsWith('smart-sing-box-')).length,1)
 assert.equal(edit.external.filter(e=>e.id.startsWith('smart-Mihomo / Clash-')).length,21)
 assert.equal(item.external.length,2)
`))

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
 const mapped=SubLiteCodec.format(snapshot(),{name:'组合',id:'x',enabled:true,rule:'仅节点',fmt:'Mihomo / Clash',src:'手选组合',ids:['one']},'Mihomo / Clash')
 assert.equal(mapped.exported,1)
 assert.match(mapped.warnings.join(' '),/unsupportedOption/)
 assert.ok(mapped.ignored.some(x=>x.field==='unsupportedOption'))
 compose()
 submit({...fields(),fmt:'Mihomo / Clash'})
 assert.equal(subs.length,2)
 assert.ok(subs.some(s=>s.fmt==='Mihomo / Clash'))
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
test('deletion uses stable identity and rolls back failed saves for subscriptions, nodes and sources',async()=>{
 await runModalPanelTest(`
 ;(async()=>{
  cloud=true;toast=()=>{};go=()=>{};render=()=>{};note=()=>{}
  let mode='offline',server=null,rev=0,posts=0,saves=0
  revision=0;locked=false;lastSaved=''
  callAPI=async(k,v)=>{
   if(k==='state'&&v){
    posts++
    if(mode==='offline')throw Error('offline')
    server=JSON.parse(JSON.stringify(v.state));rev++;saves++;return {revision:rev}
   }
   if(k==='state'){if(mode==='offline')throw Error('offline');return {state:server,revision:rev}}
  }
  const names=()=>subs.map(s=>s.name).join(',')
  function reset(list){subs=list;mode='offline';server=null;rev=0;posts=0;saves=0;revision=0;locked=false;err.textContent='';lastSaved=JSON.stringify(snapshot())}
  const A={id:'sub-a',name:'A',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
  const B={id:'sub-b',name:'B',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
  const C={id:'sub-c',name:'C',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
  for(const [index,left] of [[0,'B,C'],[1,'A,C'],[2,'A,B']]){
   reset([{...A},{...B},{...C}])
   removeItem(3,index)
   await submit({})
   assert.equal(err.textContent,'offline')
   assert.equal(names(),'A,B,C')
   assert.equal(saves,0)
   mode='ok'
   await submit({})
   assert.equal(names(),left)
   assert.equal(saves,1)
   assert.equal(server.subs.map(s=>s.name).join(','),left)
   assert.equal(dialog.open,false)
  }
  reset([{...A},{...B},{...C}])
  removeItem(3,1);await submit({});assert.equal(names(),'A,B,C');assert.equal(saves,0)
  dialog.close()
  reset([{...A},{...B},{...C}])
  removeItem(3,1);mode='ok'
  const p1=submit({}),p2=submit({});await p1;await p2
  assert.equal(posts,1);assert.equal(saves,1);assert.equal(names(),'A,C')
  await submit({});assert.equal(posts,1);assert.equal(saves,1);assert.equal(names(),'A,C')
  const N=i=>({uid:'n'+i,name:'N'+i,src:'S',type:'TROJAN',url:'trojan://p@'+i+'.example.org:443#N'+i,ok:null})
  nodes=[N(1),N(2),N(3)]
  subs=[{id:'sub-1',name:'One',enabled:true,fmt:'URI',rule:'仅节点',src:'S',ids:['n1','n3']},{id:'sub-2',name:'Two',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合',ids:['n2']}]
  const subsBefore=JSON.stringify(subs),n1=nodes[0],n3=nodes[2]
  reset(subs)
  removeItem(2,1);await submit({});assert.equal(nodes.map(n=>n.name).join(','),'N1,N2,N3')
  mode='ok';await submit({});assert.equal(nodes.map(n=>n.name).join(','),'N1,N3')
  assert.equal(JSON.stringify(subs),subsBefore)
  assert.equal(nodes[0],n1);assert.equal(nodes[1],n3)
  assert.equal(server.nodes.map(n=>n.uid).join(','),'n1,n3')
  sources=[{name:'S1',enabled:true,mode:'manual',url:'',cycle:'跟随全局'},{name:'S2',enabled:true,mode:'manual',url:'',cycle:'跟随全局'},{name:'S3',enabled:true,mode:'manual',url:'',cycle:'跟随全局'}]
  nodes=[{...N(1),src:'S1'},{...N(2),src:'S2'},{...N(3),src:'S3'}]
  subs=[{id:'sub-x',name:'Keep',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合',ids:['n1','n3']},{id:'sub-y',name:'Other',enabled:true,fmt:'URI',rule:'仅节点',src:'S2',ids:['n2']}]
  const subsRef=subs[0],subsJson=JSON.stringify(subs),s1=sources[0],s3=sources[2],node1=nodes[0],node3=nodes[2]
  reset(subs)
  deleteSource(1);await submit({})
  assert.equal(err.textContent,'offline')
  assert.equal(sources.map(s=>s.name).join(','),'S1,S2,S3')
  assert.equal(nodes.map(n=>n.uid).join(','),'n1,n2,n3')
  mode='ok';await submit({})
  assert.equal(sources.map(s=>s.name).join(','),'S1,S3')
  assert.equal(nodes.map(n=>n.uid).join(','),'n1,n3')
  assert.equal(JSON.stringify(subs),subsJson)
  assert.equal(subs[0],subsRef);assert.equal(sources[0],s1);assert.equal(sources[1],s3);assert.equal(nodes[0],node1);assert.equal(nodes[1],node3)
  assert.equal(server.sources.map(s=>s.name).join(','),'S1,S3')
 })()`)
})

test('interrupted saves reconcile lost responses and stop on conflicting revisions',async()=>{
 await runModalPanelTest(`
 ;(async()=>{
  cloud=true;toast=()=>{};go=()=>{};render=()=>{};note=()=>{}
  let scenario='ok',server=null,rev=0,posts=0,saves=0,getFail=false
  revision=0;locked=false;lastSaved=''
  callAPI=async(k,v)=>{
   if(k==='state'&&v){
    posts++
    if(v.revision!==rev){const e=Error('云端已有新版本，请先下载备份再刷新。');e.status=409;locked=true;throw e}
    if(scenario==='lost-getfail'){server=JSON.parse(JSON.stringify(v.state));rev++;saves++;scenario='ok';getFail=true;throw Error('timeout')}
    if(scenario==='lost'){server=JSON.parse(JSON.stringify(v.state));rev++;saves++;scenario='ok';throw Error('timeout')}
    server=JSON.parse(JSON.stringify(v.state));rev++;saves++;return {revision:rev}
   }
   if(k==='state'){
    if(getFail){getFail=false;throw Error('offline')}
    if(scenario==='offline')throw Error('offline')
    return {state:server,revision:rev}
   }
  }
  const A={id:'sub-a',name:'A',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
  const B={id:'sub-b',name:'B',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
  const reset=()=>{subs=[{...A},{...B}];revision=0;locked=false;server=null;rev=0;posts=0;saves=0;getFail=false;err.textContent='';lastSaved=JSON.stringify(snapshot())}
  scenario='lost';reset();removeItem(3,0);await submit({})
  assert.equal(err.textContent,'');assert.equal(saves,1);assert.equal(dialog.open,false)
  assert.equal(subs.map(s=>s.name).join(','),'B');assert.equal(revision,1);assert.equal(lastSaved,JSON.stringify(snapshot()));assert.equal(locked,false)
  scenario='lost-getfail';reset();removeItem(3,0);await submit({})
  assert.equal(err.textContent,'timeout')
  assert.equal(subs.map(s=>s.name).join(','),'A,B');assert.equal(saves,1);assert.equal(revision,0);assert.equal(posts,1)
  await submit({})
  assert.equal(err.textContent,'');assert.equal(saves,1);assert.equal(posts,2)
  assert.equal(subs.map(s=>s.name).join(','),'B');assert.equal(revision,1);assert.equal(locked,false);assert.equal(dialog.open,false)
  scenario='ok';reset();revision=0;server={...JSON.parse(JSON.stringify(snapshot())),period:'每周'};rev=2
  removeItem(3,0);await submit({})
  assert.match(err.textContent,/云端已有新版本/)
  assert.equal(subs.map(s=>s.name).join(','),'A,B');assert.equal(server.period,'每周');assert.equal(saves,0);assert.equal(posts,1);assert.equal(locked,true)
 })()`)
})

test('failed modal saves roll back plan, rules, templates and keep committed inline edits',async()=>{
 await runModalPanelTest(`
 ;(async()=>{
  cloud=true;toast=()=>{};go=()=>{};render=()=>{};note=()=>{}
  let fail=true,saved=[],rev=0
  revision=0;lastSaved=''
  callAPI=async(k,v)=>{
   if(k==='state'&&v){if(fail)throw Error('offline');saved.push(JSON.parse(JSON.stringify(v.state)));rev++;return {revision:rev}}
   if(k==='state'){if(fail)throw Error('offline');return {state:saved.at(-1)??null,revision:rev}}
  }
  const reset=()=>{fail=true;saved=[];rev=0;revision=0;locked=false;period='每天';at='04:00';zoneOffset=-480;sources=[{name:'S1',enabled:true,mode:'manual',url:'',cycle:'跟随全局'},{name:'S2',enabled:true,mode:'manual',url:'',cycle:'1 小时'}];rules=['智能分流','全局代理','仅节点','我的模板'];templates=['a','b','c','old'];subs=[{id:'sub-a',name:'A',enabled:true,fmt:'URI',rule:'我的模板',src:'手选组合'},{id:'sub-b',name:'B',enabled:true,fmt:'URI',rule:'全局代理',src:'手选组合'}];err.textContent='';dialog.open=true;lastSaved=JSON.stringify(snapshot())}
  reset()
  plan();await submit({period:'每 6 小时',at:'08:30',all:'on'})
  assert.equal(err.textContent,'offline')
  assert.equal(period,'每天');assert.equal(at,'04:00');assert.equal(zoneOffset,-480)
  assert.equal(sources.map(s=>s.cycle).join(','),'跟随全局,1 小时')
  dialog.close()
  fail=false
  rename('sub',0,'原位草稿')
  editRule(3);await submit({name:'新模板',text:'new'})
  assert.equal(err.textContent,'')
  assert.equal(saved.length,1)
  assert.equal(saved[0].period,'每天');assert.equal(saved[0].at,'04:00');assert.equal(saved[0].offset,-480)
  assert.equal(saved[0].sources.map(s=>s.cycle).join(','),'跟随全局,1 小时')
  assert.equal(saved[0].subs[0].name,'原位草稿')
  assert.equal(subs[0].name,'原位草稿')
  assert.equal(rules[3],'新模板');assert.equal(templates[3],'new')
  assert.equal(subs[0].rule,'新模板');assert.equal(subs[1].rule,'全局代理')
  const before=JSON.stringify({rules,templates,subs})
  fail=true
  editRule(3);await submit({name:'坏名字',text:'bad'})
  assert.equal(err.textContent,'offline')
  assert.equal(JSON.stringify({rules,templates,subs}),before)
  dialog.close();err.textContent=''
  plan();await submit({period:'仅手动',at:'23:00'})
  assert.equal(period,'每天');assert.equal(at,'04:00')
 })()`)
})

test('failed manual selection edit restores selection state and references',async()=>{
 await runModalPanelTest(`
 ;(async()=>{
  cloud=true;toast=()=>{};go=()=>{};render=()=>{};note=()=>{};rulePicker=()=>{};readRoutes=()=>[]
  revision=0;lastSaved='';locked=false
  callAPI=async(k,v)=>{if(k==='state')throw Error('offline')}
  nodes=[{uid:'n1',name:'N1',type:'TROJAN',src:'S',url:'trojan://a@example.org:443',ok:true},{uid:'n2',name:'N2',type:'TROJAN',src:'S',url:'trojan://b@example.org:443',ok:true}]
  sources=[{name:'S',enabled:true}]
  const sub={id:'sub-1',name:'组合',enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合',ids:['n1']}
  subs=[sub];editCombo=sub;chosen=new Set(['n2']);lastSaved=JSON.stringify(snapshot());err.textContent=''
  compose();await submit({name:'改名',enabled:'on',fmt:'URI',rule:'仅节点',filterAds:'on'})
  assert.equal(err.textContent,'offline')
  assert.equal(editCombo,sub);assert.equal(sub.name,'组合');assert.equal(sub.ids.join(),'n1')
  assert.equal([...chosen].join(),'n2')
  dialog.close();editCombo=null;chosen.clear();chosen.add('n1');lastSaved=JSON.stringify(snapshot())
  const before=subs.length;compose();await submit({name:'新组合',enabled:'on',fmt:'URI',rule:'仅节点',filterAds:'on'})
  assert.equal(subs.length,before);assert.equal(chosen.has('n1'),true);assert.equal(editCombo,null)
 })()`)
})

test('template editor shares rule name validation and keeps subscription references',async()=>{
 await runModalPanelTest(`
 ;(async()=>{
  cloud=true;toast=()=>{};go=()=>{};render=()=>{};note=()=>{}
  let saved=[],rev=0;revision=0;lastSaved=''
  callAPI=async(k,v)=>{
   if(k==='state'&&v){saved.push(JSON.parse(JSON.stringify(v.state)));rev++;return {revision:rev}}
   if(k==='state')return {state:saved.at(-1)??null,revision:rev}
  }
  rules=['智能分流','全局代理','仅节点','我的模板'];templates=['a','b','c','old']
  subs=[{id:'sub-a',name:'A',enabled:true,fmt:'URI',rule:'我的模板',src:'手选组合'},{id:'sub-b',name:'B',enabled:true,fmt:'URI',rule:'全局代理',src:'手选组合'}]
  nodes=[];sources=[];err.textContent='';lastSaved=JSON.stringify(snapshot())
  const original=JSON.stringify({rules,templates,subs})
  editRule(0);await submit({name:'仅节点',text:'x'})
  assert.match(err.textContent,/名称已存在/)
  editRule(0);await submit({name:'新名称',text:'x'})
  assert.match(err.textContent,/预置模板不可改名/)
  editRule(3);await submit({name:'  仅节点  ',text:'x'})
  assert.match(err.textContent,/名称已存在/)
  editRule(3);await submit({name:'   ',text:'x'})
  assert.match(err.textContent,/请填写有效名称/)
  editRule(3);await submit({name:'x'.repeat(513),text:'x'})
  assert.match(err.textContent,/请填写有效名称/)
  editRule(3);await submit({name:'bad'+String.fromCharCode(1)+'name',text:'x'})
  assert.match(err.textContent,/请填写有效名称/)
  assert.equal(saved.length,0)
  assert.equal(JSON.stringify({rules,templates,subs}),original)
  dialog.close()
  editRule(3);await submit({name:'  新模板  ',text:'new'})
  assert.equal(err.textContent,'')
  assert.equal(rules[3],'新模板');assert.equal(templates[3],'new')
  assert.equal(subs[0].rule,'新模板');assert.equal(subs[1].rule,'全局代理');assert.equal(subs[0].id,'sub-a')
  assert.equal(saved.at(-1).rules[3],'新模板');assert.equal(saved.at(-1).subs[0].rule,'新模板')
  editRule(0);await submit({name:' 智能分流 ',text:'preset text'})
  assert.equal(err.textContent,'')
  assert.equal(rules[0],'智能分流');assert.equal(templates[0],'preset text')
  rules.push('仅节点');templates.push('dup');lastSaved=JSON.stringify(snapshot())
  editRule(rules.length-1);await submit({name:'仅节点',text:'edited dup'})
  assert.equal(err.textContent,'')
  assert.equal(templates.at(-1),'edited dup')
  assert.equal(rules.filter(x=>x==='仅节点').length,2)
  assert.equal(subs[0].rule,'新模板')
 })()`)
})

test('legacy manual selections distinguish missing UIDs, disabled sources and notice filtering',()=>runPanelTest(`
(async()=>{
 const original={id:'legacy-id',name:'旧手选',ids:['gone'],enabled:true,fmt:'URI',rule:'仅节点',src:'手选组合'}
 nodes=[{uid:'live',name:'HK 01',type:'TROJAN',src:'A',url:'trojan://a@example.org:443',ok:true}]
 sources=[{name:'A',enabled:true}]
 assert.match(subscriptionRow(original,0).join(''),/无可用节点/)
 assert.equal(SubLiteCodec.selectNodes({nodes,sources},original,false).nodes.length,0)
 const matched={...original,ids:['live']}
 assert.equal(SubLiteCodec.selectNodes({nodes,sources},matched,false).nodes.length,1)
 sources[0].enabled=false
 assert.equal(SubLiteCodec.selectNodes({nodes,sources},matched,false).nodes.length,0)
 assert.match(subscriptionRow(matched,0).join(''),/无可用节点/)
 sources[0].enabled=true
 nodes[0].ok=false
 assert.equal(SubLiteCodec.selectNodes({nodes,sources},matched,false).nodes.length,1)
 nodes[0].ok=null;nodes[0].name='官网 示例'
 assert.equal(SubLiteCodec.selectNodes({nodes,sources},matched,false).nodes.length,0)
 assert.match(subscriptionRow(matched,0).join(''),/无可用节点/)
 matched.filterAds=false
 assert.equal(SubLiteCodec.selectNodes({nodes,sources},matched,false).nodes.length,1)
 const n=nodes[0];n.name='HK 本地';const d=SubLiteCodec.parseNode(n.url);d.name=n.name;n.url=SubLiteCodec.encodeNode(d);n.originalKey=SubLiteCodec.nodeKey('trojan://a@example.org:443#HK 01')
 const state={nodes:[n]};SubLiteCodec.mergeFeed(state,{name:'A'},SubLiteCodec.parseFeed('trojan://a@example.org:443#HK 01','A'))
 assert.equal(state.nodes.length,1);assert.equal(state.nodes[0].uid,'live');assert.equal(state.nodes[0].name,'HK 本地')
 nodes=[{uid:'new',name:'新节点',type:'TROJAN',src:'A',url:'trojan://b@example.org:443',ok:true}]
 sources=[{name:'A',enabled:true}]
 const before=original.id
 let submitted;go=()=>{};modal=(t,h,save)=>{submitted=save};rulePicker=()=>{};readRoutes=()=>[];share=()=>{}
 subs=[original];reselect(0);assert.equal(chosen.size,0);chosen.add('new');compose()
 submitted({name:original.name,enabled:'on',fmt:'URI',rule:'仅节点',filterAds:'on'})
 assert.equal(original.id,before);assert.equal(original.ids.join(),'new')
 assert.match(subscriptionRow(original,0).join(''),/>导出</)
})()`))

test('sidebar closes on outside or blank clicks without swallowing menu and buttons',async()=>{
 await runModalPanelTest(`
 const click=target=>{for(const fn of listeners.click||[])fn({target})};
 const opened=()=>aside.classList.contains('open');
 aside.classList.add('open');
 click({closest:()=>null});
 assert.equal(opened(),false);
 aside.classList.add('open');
 const menu={closest:s=>s==='#menu'?menu:null};
 click(menu);
 assert.equal(opened(),true);
 aside.classList.add('open');
 const button={closest:s=>s==='aside button,aside a,aside input,aside select,aside textarea'?button:null};
 click(button);
 assert.equal(opened(),true);
 aside.classList.add('open');
 click({closest:()=>null});
 assert.equal(opened(),false);
 `)
})
