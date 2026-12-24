import {check,bytes,b64,decode,sourceURL} from './state.mjs'

export const supported=['URI','Base64','Mihomo / Clash','Stash','sing-box','Surge','Shadowrocket','Quantumult X','Loon']
function parsed(n){
 let url=n.url
 if(/^vmess:\/\//i.test(url)){
 const v=JSON.parse(decode(url.slice(8).split('#')[0]))
 const q=new URLSearchParams({type:v.net||'tcp',security:v.tls||'',sni:v.sni||v.host||'',host:v.host||'',path:v.path||'',serviceName:v.path||'',scy:v.scy||'auto',aid:v.aid||0})
 url='vmess://'+v.id+'@'+(v.add.includes(':')?'['+v.add+']':v.add)+':'+v.port+'?'+q
 }
 if(/^ss:\/\//i.test(url)&&!url.split('#')[0].includes('@'))url='ss://'+decode(url.slice(5).split('#')[0])
 const u=new URL(url),q=Object.fromEntries(u.searchParams),server=u.hostname.replace(/^\[|\]$/g,''),port=+(u.port||(u.protocol==='https:'?443:u.protocol==='http:'?80:0))
 let type=u.protocol.slice(0,-1)
 type=({hy2:'hysteria2',https:'http',socks:'socks5'})[type]||type
 check(server&&port>=1&&port<=65535&&/^[a-zA-Z0-9.:-]+$/.test(server)&&!q.plugin)
 const net=q.type||'tcp',name=n.name.replace(/[,\r\n\[\]=#;|]/g,' ').trim().slice(0,100)||'Node'
 const a=decodeURIComponent(u.username),b=decodeURIComponent(u.password)
 let p={name,type,server,port}
 check(['tcp','ws','grpc'].includes(net)&&!['1','true'].includes(q.allowInsecure))
 if(['vless','vmess'].includes(type)){check(a);p.uuid=a;p.network=net
 if(type==='vmess'){p.alterId=+q.aid||0;p.cipher=q.scy||'auto'}else if(q.flow)p.flow=q.flow
 }else if(type==='ss'){
 let auth=b?a+':'+b:decode(a),i=auth.indexOf(':');check(i>0);p.cipher=auth.slice(0,i);p.password=auth.slice(i+1)
 }else if(['trojan','hysteria2','anytls'].includes(type)){check(a);p.password=a}
 else if(type==='tuic'){check(a&&b);p.uuid=a;p.password=b}
 else if(['http','socks5'].includes(type)){if(a)p.username=a;if(b)p.password=b}
 else throw Error('unsupported')
 if(net==='ws'){p.network='ws';p['ws-opts']={path:q.path||'/',...(q.host?{headers:{Host:q.host}}:{})}}
 if(net==='grpc'){p.network='grpc';p['grpc-opts']={'grpc-service-name':q.serviceName||''}}
 if(q.security==='tls'||q.security==='reality'||u.protocol==='https:'||['trojan','tuic','hysteria2','anytls'].includes(type)){
 if(['vmess','vless','http'].includes(type))p.tls=true
 if(q.sni)p[['vless','vmess'].includes(type)?'servername':'sni']=q.sni
 if(q.fp)p['client-fingerprint']=q.fp
 if(q.alpn)p.alpn=q.alpn.split(',')
 if(q.security==='reality'){check(q.pbk);p['reality-opts']={'public-key':q.pbk,'short-id':q.sid||''};p['client-fingerprint']=q.fp||'chrome'}
 }
 if(type==='hysteria2'&&q.obfs){p.obfs=q.obfs;p['obfs-password']=q['obfs-password']}
 return p
}
function sing(p){
 const type=({ss:'shadowsocks',socks5:'socks'})[p.type]||p.type
 const v={tag:p.name,type,server:p.server,server_port:p.port}
 for(const k of ['username','uuid','password','flow'])if(p[k])v[k]=p[k]
 if(type==='shadowsocks')v.method=p.cipher
 if(type==='vmess'){v.security=p.cipher;v.alter_id=p.alterId}
 if(p.tls||['trojan','tuic','hysteria2','anytls'].includes(type)){
 v.tls={enabled:true,server_name:p.servername||p.sni||p.server,alpn:p.alpn}
 if(p['client-fingerprint'])v.tls.utls={enabled:true,fingerprint:p['client-fingerprint']}
 const r=p['reality-opts'];if(r)v.tls.reality={enabled:true,public_key:r['public-key'],short_id:r['short-id']}
 }
 if(p.obfs)v.obfs={type:p.obfs,password:p['obfs-password']}
 if(p.network==='ws')v.transport={type:'ws',...p['ws-opts']}
 if(p.network==='grpc')v.transport={type:'grpc',service_name:p['grpc-opts']['grpc-service-name']}
 return v
}
function ini(p,fmt){
 const {type,server,port,password='',cipher='',username='',name}=p
 check([server,password,cipher,username,name].every(s=>!/[\r\n,\x00-\x1f;#\[\]"\\]/.test(s))&&!p.network&&!p.alpn&&!p.tls)
 check(['ss','trojan'].includes(type))
 const sni=p.sni||server;check(/^[a-zA-Z0-9.-]+$/.test(sni))
 if(fmt==='Quantumult X')return (type==='ss'?'shadowsocks='+server+':'+port+', method='+cipher:',').replace(/^,$/,'trojan='+server+':'+port+', over-tls=true, tls-host='+sni)+', password='+password+', tag='+name
 if(fmt==='Loon')return name+' = '+(type==='ss'?'Shadowsocks,'+server+','+port+','+cipher+',"'+password+'"':'Trojan,'+server+','+port+',"'+password+'",tls-name:'+sni)
 return name+' = '+type+', '+server+', '+port+', '+(type==='ss'?'encrypt-method='+cipher:'sni='+sni)+', password='+password
}
function clauses(rule){
 const t=rule.content.trim()
 if(t.startsWith('https://'))return []
 if(t.startsWith('{'))return JSON.parse(t).rules.flatMap(r=>['domain','domain_suffix','ip_cidr'].flatMap(k=>[r[k]||[]].flat().map(v=>[k.toUpperCase().replace('_','-'),v])))
 return t.split(/\r?\n/).map(l=>l.trim().replace(/^-\s*/,'').split(',').slice(0,2)).map(([k,d])=>[k.replace(/^HOST/,'DOMAIN'),d])
}
const safeClause=([k,d])=>['DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD','IP-CIDR','IP-CIDR6'].includes(k)&&typeof d==='string'&&/^[a-zA-Z0-9_:.\/-]{1,253}$/.test(d)
export function format(state,sub,fmt){
 check(supported.includes(fmt),'format')
 const scoped=new Set(sub.ids||[]),seen=new Set()
 const nodes=state.nodes.filter(n=>{
 if(n.ok===false||state.sources.some(a=>a.name===n.src&&!a.enabled))return false
 if(sub.ids?!scoped.has(n.uid):sub.src!=='全部'&&sub.src!==n.src)return false
 const key=n.url.split('#')[0];if(seen.has(key))return false;seen.add(key);return true})
 check(nodes.length,'empty')
 if(['URI','Base64'].includes(fmt)){
 const raw=nodes.map(n=>n.url).join('\n')
 return {body:fmt==='URI'?raw:b64(bytes(raw)),skipped:0}
 }
 const clash=['Mihomo / Clash','Stash'].includes(fmt),sb=fmt==='sing-box',qx=fmt==='Quantumult X'
 const pairs=[],used=new Set(['Proxy','DIRECT','REJECT','direct','block','节点选择'])
 for(const n of nodes){try{let p=parsed(n);p.name='N'+(pairs.length+1)+' '+p.name
 if(!clash&&!sb)ini(p,fmt)
 if(fmt==='Stash'&&p['reality-opts'])continue
 pairs.push({n,p});used.add(p.name)}catch{}}
 check(pairs.length,'empty')
 let groups=[{name:'Proxy',members:pairs.map(x=>x.p.name)}],rules=[],remote={},singSets=[]
 for(const e of sub.external||[]){
 const x=[...(state.catalog||[]),...(state.custom||[])].find(r=>r.id===e.id&&r.fmt===fmt)
 if(!x)continue
 const target=e.target||e.policy
 let to=({'直连':'DIRECT','拒绝':'REJECT','代理':'Proxy'})[target]
 if(to==='Proxy'&&x.id==='smart-'+fmt+'-'+x.group&&/^[A-Za-z]{2,20}$/.test(x.group)&&!used.has(x.group)){
 to=x.group
 used.add(to)
 groups.push({name:to,members:['Proxy',...groups[0].members]})
 }
 if(!to){
 const match=state.subs.find(t=>'c:'+t.id===target)
 const members=pairs.filter(({n,p})=>target==='n:'+n.uid||target==='g:来源 · '+n.src||target.toLowerCase()==='g:协议 · '+p.type||target.startsWith('g:地区 · ')&&n.name.includes(target.split(' ').pop())||match?.ids?.includes(n.uid)).map(x=>x.p.name)
 check(members.length,'target')
 if(members.length===1)to=members[0]
 else{to='Group'+groups.length;groups.push({name:to,members})}
 }
 if(x.content.startsWith('https://')){
 const u=sourceURL(x.content);const tag='set'+(Object.keys(remote).length+singSets.length)
 if(clash){remote[tag]={type:'http',behavior:x.kind.includes('domain')?'domain':'classical',format:u.pathname.endsWith('.list')?'text':'yaml',url:u.href,path:'./rules/'+tag+'.yaml',interval:86400};rules.push(['RULE-SET',tag,to])}
 else if(sb){singSets.push({type:'remote',tag,format:u.pathname.endsWith('.srs')?'binary':'source',url:u.href,download_detour:'direct'});rules.push(['RULE-SET',tag,to])}
 else if(!qx&&!/[,\s]/.test(u.href))rules.push(['RULE-SET',u.href,to])
 else throw Error('format')
 }else for(const [k,d] of clauses(x).filter(safeClause))rules.push([k,d,to])
 }
 const skipped=nodes.length-pairs.length
 if(clash)return {skipped,body:Object.entries({proxies:pairs.map(x=>x.p),'proxy-groups':groups.map(g=>({name:g.name,type:'select',proxies:g.members})),'rule-providers':remote,rules:[...rules.map(r=>r.join(',')),'MATCH,Proxy']}).map(([key,value])=>key+': '+JSON.stringify(value)).join('\n')+'\n'}
 if(sb)return {skipped,body:JSON.stringify({outbounds:[...groups.map(g=>({type:'selector',tag:g.name,outbounds:g.members})),{type:'direct',tag:'direct'},...pairs.map(x=>sing(x.p))],route:{final:'Proxy',rule_set:singSets,rules:rules.map(([k,d,to])=>({[({'IP-CIDR6':'ip_cidr'})[k]||k.toLowerCase().replace('-','_')]:[d],...to==='REJECT'?{action:'reject'}:{action:'route',outbound:to==='DIRECT'?'direct':to}}))}},null,2)}
 const lines=pairs.map(x=>ini(x.p,fmt)),mapTarget=x=>qx&&['REJECT','DIRECT'].includes(x)?x.toLowerCase():x
 const filters=rules.map(([k,d,t])=>[qx?k.replace('DOMAIN','host').toLowerCase():k,d,mapTarget(t)].join(','))
 return {skipped,body:[qx?'[server_local]':'[Proxy]',...lines,qx?'[policy]':'[Proxy Group]',...groups.map(g=>(qx?'static='+g.name:g.name+' = select')+', '+g.members.join(', ')),qx?'[filter_local]':'[Rule]',...filters,qx?'final,Proxy':'FINAL,Proxy'].join('\n')}
}
