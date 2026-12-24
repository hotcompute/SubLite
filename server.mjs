import {createServer} from 'node:http'
import {readFileSync} from 'node:fs'
import {createHash,timingSafeEqual,randomBytes} from 'node:crypto'
import {DatabaseSync} from 'node:sqlite'
const host=process.env.PANEL_HOST
const digest=process.env.ADMIN_HASH
if(!/^[a-z0-9.-]+$/.test(host||'')||!host||!digest||!/^[a-f0-9]{64}$/.test(digest))throw Error('Missing valid panel settings')
const db=new DatabaseSync(process.env.AUDIT_DB||'/data/audit.sqlite')
db.exec('CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, observed INTEGER NOT NULL, outcome TEXT NOT NULL)')
const sessions=new Map(), attempts=new Map()
const now=()=>Math.floor(Date.now()/1000)
function clean(){
 db.prepare('DELETE FROM visits WHERE observed < ?').run(now()-30*86400)
 for(const map of [sessions,attempts])for(const [k,v] of map)if(v.until<=now())map.delete(k)
}
clean();setInterval(clean,3600000).unref()
const panel=readFileSync(new URL('./SubLite.html',import.meta.url))
const login=msg=>'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SubLite · 登录</title><style>body{background:#f6f7fc;color:#182340;font:16px system-ui;display:grid;place-items:center;min-height:90vh}form{background:white;border-radius:20px;padding:32px;width:min(320px,72vw)}input,button{padding:13px;display:block;width:100%;box-sizing:border-box;border:1px solid #ddd;border-radius:9px;margin:14px 0;font:inherit}button{background:#6454eb;color:white}p{color:#77413b}</style><form method="post" action="/login"><h1>SubLite</h1><label>管理员密码<input name="password" type="password" required autocomplete="current-password"></label><button>登录</button><p>'+msg+'</p></form></html>'
const cookie='__Host-sublite'
function record(outcome){db.prepare('INSERT INTO visits(observed,outcome) VALUES (?,?)').run(now(),outcome)}
export const server=createServer(async(req,res)=>{
 const send=(status,body='',type='text/html; charset=utf-8')=>{res.writeHead(status,{'Content-Type':type});res.end(body)}
 res.setHeader('Cache-Control','no-store')
 res.setHeader('X-Frame-Options','DENY')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('Referrer-Policy','no-referrer')
 res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
 try{
 if(req.headers.host!==host||req.headers['x-forwarded-proto']!=='https')return send(403)
 const path=req.url.split('?')[0]
 const sid=(req.headers.cookie||'').split(/; */).find(s=>s.startsWith(cookie+'='))?.slice(cookie.length+1)
 const auth=sessions.get(sid)?.until>now()
 const setCookie=(id,age)=>res.setHeader('Set-Cookie',cookie+'='+id+'; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age='+age)
 const home=()=>{res.setHeader('Location','/');send(303)}
 if(req.method==='POST'){
  if(req.headers.origin!=='https://'+host)return send(403)
  if(path==='/logout'){sessions.delete(sid);setCookie('',0);return home()}
  if(path!=='/login'||req.headers['content-type']?.split(';')[0]!=='application/x-www-form-urlencoded')return send(400)
  const ip=req.headers['x-real-ip']||req.socket.remoteAddress
  let a=attempts.get(ip)
  if(!a||a.until<=now())a={count:0,until:now()+600}
  if(a.count>=8)return send(429,login('尝试过多，请稍后重试'))
  attempts.set(ip,a);a.count++
  let body=''
  for await(const chunk of req){body+=chunk;if(body.length>1024)return send(413)}
  const hash=createHash('sha256').update(new URLSearchParams(body).get('password')||'').digest()
  if(!timingSafeEqual(hash,Buffer.from(digest,'hex'))){record('denied');return send(401,login('密码不正确'))}
  record('allowed');attempts.delete(ip);sessions.delete(sid)
  const id=randomBytes(32).toString('hex');sessions.set(id,{until:now()+28800});setCookie(id,28800);return home()
 }
 if(req.method!=='GET')return send(405)
 if(path==='/api/state'&&auth){res.setHeader('X-SubLite-Platform','vps');return send(404)}
 if(path==='/api/audit'){
  res.setHeader('X-SubLite-Platform','vps')
  if(!auth||req.headers['x-sublite-ui']!=='1'||req.headers['sec-fetch-site']!=='same-origin')return send(403)
  return send(200,JSON.stringify(db.prepare('SELECT observed,outcome FROM visits ORDER BY id DESC LIMIT 50').all()),'application/json')
 }
 if(path!=='/'&&path!=='/SubLite.html')return send(404)
 if(!auth)return send(200,login(''))
 res.setHeader('Content-Security-Policy',"frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
 return send(200,panel)
 }catch{if(!res.headersSent)send(503);else res.destroy()}
})
if(process.env.SUBLITE_TEST!=='1')server.listen(8080,'0.0.0.0')
