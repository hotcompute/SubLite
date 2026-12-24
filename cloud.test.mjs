import test from 'node:test'
import assert from 'node:assert/strict'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import {parseFeed,save,load,open,due,pull,b64,bytes} from './state.mjs'
import {format,supported} from './formats.mjs'
import {api,readSubscription} from './api.mjs'
import app from './public/bundle.mjs'
import {parse} from 'yaml'
const raw='trojan://pwd@example.org:443?sni=example.org#Test'
function setup(){
 const db=new DatabaseSync(':memory:');db.exec(readFileSync('schema.sql','utf8'))
 const DB={prepare(sql){const q=db.prepare(sql);let args=[];return {bind(...a){args=a;return this},first(){return q.get(...args)},run(){return {meta:q.run(...args)}}}},batch:ops=>ops.map(op=>op.run())}
 const env={DB,DATA_KEY:'12'.repeat(32),PANEL_HOST:'panel.example.com',SUB_HOST:'sub.example.com',ACCESS_TEAM:'test',ACCESS_AUD:'test',ADMIN_EMAIL:'test@example.com'}
 const sub={name:'personal',src:'全部',id:crypto.randomUUID(),enabled:true,rule:'智能分流',fmt:'URI'}
 const state={nodes:parseFeed(raw,'source').nodes,subs:[sub],sources:[],catalog:[],custom:[],templates:[],rules:[],opts:Array(9).fill(true),period:'每天',offset:0,at:'04:00',order:'',pat:'',rep:''}
 return {env,db,sub,state}
}
test('encrypted D1, stale writes and authenticated reads',async()=>{
 const {env,state,db}=setup()
 assert.equal(await save(env,state,0,'save'),1)
 assert.equal((await load(env)).state.nodes[0].url,raw)
 const row=db.prepare('select * from workspace').get()
 assert.ok(!row.sealed.includes('example.org'))
 await assert.rejects(open(env,row.sealed,2))
 await assert.rejects(save(env,state,0,'save'),/conflict/)
 assert.equal(await save(env,state,1,'save'),2)
})
test('public links respect host, signature, selection, revocation and admin separation',async()=>{
 const {env,state,sub}=setup()
 const r=new Request('https://panel.example.com/api/export',{method:'POST',headers:{'content-type':'application/json',origin:'https://panel.example.com','x-sublite-ui':'1','sec-fetch-site':'same-origin'},body:JSON.stringify({id:sub.id,revision:1,fmt:'URI'})})
 sub.ids=[state.nodes[0].uid];state.nodes.push(...parseFeed(raw.replace('pwd','other'),'other').nodes)
 await save(env,state,0,'save')
 assert.equal((await app.fetch(r,env)).status,401)
 assert.equal((await app.fetch(new Request('https://sub.example.com/api/state'),env)).status,404)
 const {link}=await (await api(r,env)).json()
 assert.equal(await (await readSubscription(new Request(link),env)).text(),raw)
 assert.equal((await readSubscription(new Request(link+'x'),env)).status,404)
 sub.enabled=false;await save(env,state,1,'save')
 assert.equal((await readSubscription(new Request(link),env)).status,404)
})
test('feed parsing and clients',()=>{
 const {sub,state}=setup()
 assert.equal(parseFeed(b64(bytes(raw)),'x').nodes.length,1)
 const y=format(state,sub,'Mihomo / Clash').body
 assert.equal(parse(y).proxies[0].password,'pwd')
 assert.equal(parseFeed(y,'x').nodes.length,1)
 assert.equal(parseFeed(format(state,sub,'sing-box').body,'x').nodes.length,1)
 for(const f of supported)assert.ok(format(state,sub,f).body.length>10)
 const vless='vless://'+crypto.randomUUID()+'@example.org:443?security=reality&pbk=publicKey&sid=01&fp=chrome&sni=example.com#A'
 state.nodes=parseFeed(vless+'\nhy2://pass@example.org:443#B','test').nodes
 assert.equal(JSON.parse(format(state,sub,'sing-box').body).outbounds[2].tls.reality.short_id,'01')
 assert.equal(parse(format(state,sub,'Mihomo / Clash').body).proxies.length,2)
})
test('failed refresh keeps valid rows, scheduled and manual modes',async()=>{
 const {env,state}=setup(),a={name:'source',cycle:'跟随全局',enabled:true,url:'https://example.org/feed',ua:'自动识别'}
 const uid=state.nodes[0].uid
 await assert.rejects(pull(state,a,env,async()=>new Response('')))
 assert.equal(state.nodes[0].uid,uid)
 await pull(state,a,env,async()=>new Response(raw))
 assert.equal(state.nodes[0].uid,uid)
 assert.equal(due(state,a,Date.now()),false)
 assert.equal(due(state,a,Date.now()+86400000),true)
 state.period='仅手动';assert.equal(due(state,a,Date.now()+86400000),false)
})
test('smart defaults route AI before Google and provide separate media selectors',()=>{
 const html=readFileSync('SubLite.html','utf8')
 const presets=html.slice(html.indexOf('const smartServices ='),html.indexOf('const presetCount='))
 const {state,sub}=setup()
 const defaults=html.slice(html.indexOf('function defaults(fmt)'),html.indexOf('async function quick()'))
 const {library,pick}=Function('formats','const library=[];'+presets+'const presetCount=library.length;'+defaults+';return {library,pick:defaults}')(supported)
 state.catalog=library
 assert.deepEqual(pick('URI'),[])
 assert.deepEqual(pick('Base64'),[])
 for(const fmt of supported.slice(2)){
 sub.external=pick(fmt)
 assert.equal(sub.external.length,21)
 const {body}=format(state,sub,fmt)
 for(const domain of ['chatgpt.com','nflxvideo.net','googlevideo.com','spotify.com','bilibili.com'])assert.ok(body.includes(domain),fmt)
 assert.ok(body.indexOf('gemini.google.com')<body.lastIndexOf('google.com'))
 if(fmt==='Mihomo / Clash'||fmt==='Stash'){
 const y=parse(body)
 assert.ok(y.rules.includes('DOMAIN-SUFFIX,chatgpt.com,ChatGPT'))
 assert.ok(y.rules.includes('DOMAIN-SUFFIX,bilibili.com,DIRECT'))
 assert.equal(y['proxy-groups'].find(g=>g.name==='Netflix').proxies[0],'Proxy')
 assert.equal(y.rules.at(-1),'MATCH,Proxy')
 }else if(fmt==='sing-box'){
 const y=JSON.parse(body)
 assert.equal(y.route.rules.find(r=>r.domain_suffix?.includes('chatgpt.com')).outbound,'ChatGPT')
 }else assert.match(body,/chatgpt\.com,ChatGPT/)
 sub.external[0].target='直连'
 assert.ok(!format(state,sub,fmt).body.includes('ChatGPT'))
 }
})
