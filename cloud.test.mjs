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
