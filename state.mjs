import {parse as yaml} from 'yaml'
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true})
export const bytes=s=>enc.encode(s)
export function b64(buf){if(buf.toBase64)return buf.toBase64();let out='';for(let i=0;i<buf.length;i+=8192)out+=String.fromCharCode(...buf.subarray(i,i+8192));return btoa(out)}
export function hex(data){return Array.from(new Uint8Array(data),n=>n.toString(16).padStart(2,'0')).join('')}
const raw=s=>Uint8Array.fromBase64?Uint8Array.fromBase64(s.replace(/-/g,"+").replace(/_/g,"/")):Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),x=>x.charCodeAt(0))
export const decode=s=>dec.decode(raw(s))
export function check(ok,msg='invalid'){if(!ok)throw new Error(msg)}
async function aes(env){
 check(/^[0-9a-f]{64}$/.test(env.DATA_KEY))
 return crypto.subtle.importKey('raw',Uint8Array.from(env.DATA_KEY.match(/../g),x=>parseInt(x,16)),'AES-GCM',false,['encrypt','decrypt'])
}
export async function seal(env,state,version){
 const iv=crypto.getRandomValues(new Uint8Array(12)),plain=bytes(JSON.stringify(state))
 check(plain.length<=1300000,'size')
 const payload=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:bytes('SubLite:'+version)},await aes(env),plain)
 return b64(iv)+'.'+b64(new Uint8Array(payload))
}
export async function open(env,data,version){
 const [iv,payload]=data.split('.')
 return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:raw(iv),additionalData:bytes('SubLite:'+version)},await aes(env),raw(payload))))
}
export async function load(env){
 const row=await env.DB.prepare('SELECT revision,sealed FROM workspace WHERE id=1').first()
 return row?{revision:row.revision,state:await open(env,row.sealed,row.revision)}:{revision:0,state:null}
}
export function validate(s){
 const text=(x,max=512)=>typeof x==='string'&&x.length<=max&&!/[\x00-\x1f\x7f]/.test(x)
 for(const [k,n] of Object.entries({sources:24,nodes:2500,subs:80,custom:200,templates:100,rules:100,opts:9}))check(Array.isArray(s[k])&&s[k].length<=n)
 check(s.opts.length===9&&s.templates.length===s.rules.length&&s.opts.every(x=>typeof x==='boolean'))
 for(const k of ['order','pat','rep','period','at'])check(text(s[k],200))
 check(/^([01]\d|2[0-3]):[0-5]\d$/.test(s.at))
 check(Number.isSafeInteger(s.offset)&&Math.abs(s.offset)<=840)
 for(const a of s.sources){
  check(text(a.name)&&a.name.trim()&&typeof a.enabled==='boolean'&&text(a.ua,255)&&text(a.url,8192)&&text(a.cycle))
  check([a.used,a.total].every(n=>n==null||Number.isFinite(n)&&n>=0))
  sourceURL(a.url)
 }
 for(const n of s.nodes)check(text(n.name,1024)&&text(n.src)&&text(n.type,64)&&text(n.uid,80)&&n.uid&&text(n.url,16000)&&validURI(n.url)&&[true,false,null].includes(n.ok))
 for(const sub of s.subs){
  check(text(sub.name)&&text(sub.fmt)&&text(sub.src)&&text(sub.rule)&&typeof sub.enabled==='boolean'&&typeof sub.id==='string'&&/^[a-f0-9-]{36}$/i.test(sub.id))
  if(sub.ids)check(Array.isArray(sub.ids)&&sub.ids.length<=2500&&sub.ids.every(id=>text(id,80)))
  if(sub.external)check(Array.isArray(sub.external)&&sub.external.length<=80&&sub.external.every(e=>text(e.id)&&text(e.policy,1024)&&(!e.target||text(e.target,1024))))
 }
 for(const r of s.custom)check(text(r.id)&&text(r.name)&&text(r.fmt)&&typeof r.content==='string'&&r.content.length<=300000&&text(r.kind)&&!r.repo)
 for(const [rows,key] of [[s.sources,'name'],[s.nodes,'uid'],[s.subs,'id'],[s.custom,'id']])check(new Set(rows.map(r=>r[key])).size===rows.length)
}
export async function save(env,state,rev,action){
 validate(state);check(Number.isSafeInteger(rev)&&rev>=0)
 const data=await seal(env,state,rev+1)
 const op=rev?env.DB.prepare('UPDATE workspace SET revision=?, sealed=? WHERE id=1 AND revision=?').bind(rev+1,data,rev):env.DB.prepare('INSERT OR IGNORE INTO workspace(id,revision,sealed) VALUES(1,1,?)').bind(data)
 const [result]=await env.DB.batch([op,env.DB.prepare('INSERT INTO changes(observed,action) SELECT unixepoch(),? WHERE changes()=1').bind(action)])
 check(result.meta.changes===1,'conflict')
 return rev+1
}
export async function limited(r,max){
 check(r.body&&Number(r.headers.get('content-length')||0)<=max,'size')
 const reader=r.body.getReader(),decoder=new TextDecoder(),parts=[];let len=0
 for(;;){const {value,done}=await reader.read();if(done)break
 if((len+=value.byteLength)>max){await reader.cancel();throw Error('size')}
 parts.push(decoder.decode(value,{stream:true}))}
 return parts.join('')+decoder.decode()
}
export function sourceURL(s){
 const u=new URL(s)
 check(u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&!u.hash&&/^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/.test(u.hostname)&&!/(^|\.)(localhost|internal|local|lan|home|invalid|test|onion|arpa|nip\.io|sslip\.io)$/.test(u.hostname))
 return u
}
const validURI=s=>/^(vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|socks5?|https?|wireguard|anytls):\/\/[^\s#]+(?:#.*)?$/i.test(s)
function fromProxy(p){
 const scheme=({shadowsocks:'ss',socks:'socks5'})[p.type]||p.type,host=p.server,port=+(p.port||p.server_port)
 check(['ss','vless','trojan','hysteria2','socks5','http','vmess','tuic','anytls'].includes(scheme)&&/^[\w.:-]+$/.test(host||'')&&port>0&&port<=65535)
 check(!p.plugin&&!p['plugin-opts']&&!p.detour&&!p['dialer-proxy']&&!p['skip-cert-verify']&&!p.tls?.insecure)
 const name=p.name||p.tag||host,net=p.transport?.type||p.network||'tcp'
 check(['tcp','udp','ws','grpc'].includes(net))
 const q=new URLSearchParams(),tls=p.tls===true||p.tls?.enabled,real=p['reality-opts']||p.tls?.reality
 const info={type:net==='udp'?'tcp':net,security:real?'reality':tls?'tls':null,sni:p.servername||p.sni||p.tls?.server_name,pbk:real?.['public-key']||real?.public_key,sid:real?.['short-id']||real?.short_id,fp:p['client-fingerprint']||p.tls?.utls?.fingerprint,flow:p.flow,path:p['ws-opts']?.path||p.transport?.path,host:p['ws-opts']?.headers?.Host||p.transport?.headers?.Host,serviceName:p['grpc-opts']?.['grpc-service-name']||p.transport?.service_name,obfs:p.obfs?.type||p.obfs,'obfs-password':p['obfs-password']||p.obfs?.password}
 for(const [k,v] of Object.entries(info))if(v)q.set(k,v)
 if(scheme==='vmess')return 'vmess://'+b64(bytes(JSON.stringify({v:'2',ps:name,add:host,port,id:p.uuid,aid:p.alterId||0,scy:p.cipher||p.security||'auto',net:info.type,tls:tls?'tls':'',sni:info.sni,path:info.path||info.serviceName,host:info.host})))
 let auth=encodeURIComponent(p.uuid||p.password||'')
 if(scheme==='ss'){check((p.cipher||p.method)&&p.password);auth=b64(bytes((p.cipher||p.method)+':'+p.password)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')}
 if(scheme==='tuic')auth+=':'+encodeURIComponent(p.password)
 if(['http','socks5'].includes(scheme))auth=p.username?encodeURIComponent(p.username)+':'+auth:''
 else check(auth)
 return scheme+'://'+(auth?auth+'@':'')+(host.includes(':')?'['+host+']':host)+':'+port+'?'+q+'#'+encodeURIComponent(name)
}
export function parseFeed(rawText,src){
 let body=rawText.trim();check(body&&body.length<=1000000)
 if(/^[\w+/=\s-]+$/.test(body)&&!body.includes('://'))body=decode(body.replace(/\s/g,'')).trim()
 let lines=[],skipped=0
 if(/^[{[]/.test(body)||/^proxies\s*:/m.test(body)){
 const doc=body.startsWith('{')||body.startsWith('[')?JSON.parse(body):yaml(body,{schema:'failsafe',maxAliasCount:0,prettyErrors:false})
 const proxies=doc.proxies||doc.outbounds||doc;check(Array.isArray(proxies)&&proxies.length<=2500)
 for(const p of proxies){try{if(p.tls==='true')p.tls=true;if(p['skip-cert-verify']==='false')delete p['skip-cert-verify'];lines.push(fromProxy(p))}catch{skipped++}}
 }else lines=body.split(/\r?\n/)
 const nodes=[],seen=new Set()
 for(const l of lines){
 const url=l.trim();if(!url||url.startsWith('#'))continue
 if(!validURI(url)||url.length>16000||/[\x00-\x1f\x7f]/.test(url)){skipped++;continue}
 const [key,frag]=url.split('#');if(seen.has(key))continue;seen.add(key)
 let name
 try{name=frag?decodeURIComponent(frag):/^vmess:/i.test(url)?JSON.parse(decode(url.slice(8))).ps:null}catch{}
 nodes.push({url,name:String(name||src+' '+(nodes.length+1)).replace(/[\x00-\x1f\x7f]/g,'').slice(0,250),type:url.split(':')[0].toUpperCase(),src,uid:crypto.randomUUID(),ok:null})
 }
 check(nodes.length&&nodes.length<=2500,'empty')
 return {nodes,skipped}
}
export async function pull(state,a,env,fetcher=fetch){
 const url=sourceURL(a.url)
 check(![env.PANEL_HOST,env.SUB_HOST].includes(url.hostname))
 const r=await fetcher(url,{redirect:'error',signal:AbortSignal.timeout(10000),headers:{'User-Agent':a.ua==='自动识别'?'v2rayN/7.0':a.ua}})
 check(r.ok&&!r.redirected)
 const result=parseFeed(await limited(r,1000000),a.name)
 const old=new Map(state.nodes.filter(n=>n.src===a.name).map(n=>[n.url.split('#')[0],n]))
 const others=state.nodes.filter(n=>n.src!==a.name)
 for(const n of result.nodes){const prev=old.get(n.url.split('#')[0]);if(prev)n.uid=prev.uid}
 check(others.length+result.nodes.length<=2500,'size')
 state.nodes=others.concat(result.nodes)
 const usage=Object.fromEntries((r.headers.get('subscription-userinfo')||'').split(';').map(x=>x.trim().split('=')))
 if(+usage.total>0&&Number.isFinite(+usage.total)){a.total=+(usage.total/1073741824).toFixed(2);a.used=+(((+usage.upload||0)+(+usage.download||0))/1073741824).toFixed(2)}
 a.time=new Date().toISOString().slice(5,16).replace('T',' ')+' UTC';a.lastOK=Date.now();a.lastTry=a.lastOK;a.skipped=result.skipped;a.failed=false
}
export function due(s,a,now){
 const cycle=a.cycle==='跟随全局'?s.period:a.cycle
 const mins={'每天':1440,'每周':10080,'1 小时':60,'6 小时':360,'12 小时':720,'每 6 小时':360,'每 12 小时':720}[cycle]
 if(!mins||!a.enabled)return false
 const [h,m]=s.at.split(':').map(Number),shift=h*60+m+s.offset
 const slot=(Math.floor((now/60000-shift)/mins)*mins+shift)*60000
 return !a.lastTry||a.lastTry<slot
}
