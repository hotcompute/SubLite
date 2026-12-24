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
 assert.match((await req('/',undefined,cookie)).text,/从导入第一个节点开始/)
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
