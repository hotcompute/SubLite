import { browserReader } from './reader.mjs'
import html from 'virtual:panel'
import {api,readSubscription,scheduledUpdate} from './api.mjs'
import {pruneDownloads} from './downloads.mjs'
import {isSubscriptionHost} from './distribution.mjs'
import { createRemoteJWKSet, jwtVerify } from 'jose'
let jwks, issuer
const headers = {'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"frame-ancestors 'none'; object-src 'none'; base-uri 'none'"}
const error = status => new Response(null,{status,headers})
export default {
 async fetch(request,env,ctx){
  const url=new URL(request.url)
  if(!env.DATA_KEY||!env.SUB_HOST||env.SUB_HOST===env.PANEL_HOST)return error(503)
  if(isSubscriptionHost(url.hostname,env))return readSubscription(request,env,ctx)
  if(!env.PANEL_HOST || url.hostname!==env.PANEL_HOST || url.protocol!=='https:')return error(403)
  if(!/^[a-z0-9-]+$/.test(env.ACCESS_TEAM||'')||!env.ACCESS_AUD||!env.ADMIN_EMAIL||!env.DB)return error(503)
  const token=request.headers.get('Cf-Access-Jwt-Assertion')
  if(!token)return error(401)
  const expected='https://'+env.ACCESS_TEAM+'.cloudflareaccess.com'
  if(issuer!==expected){
   jwks=createRemoteJWKSet(new URL(expected+'/cdn-cgi/access/certs'))
   issuer=expected
  }
  let user
  try{
   const {payload}=await jwtVerify(token,jwks,{issuer:expected,audience:env.ACCESS_AUD,algorithms:['RS256'],requiredClaims:['sub','exp','iat','email']})
   if(payload.type!=='app'||typeof payload.email!=='string'||typeof payload.sub!=='string'||!Number.isSafeInteger(payload.iat)||payload.iat>Date.now()/1000+60)return error(403)
   user=payload
  }catch{return error(403)}
  const allow=user.email.toLowerCase()===env.ADMIN_EMAIL.trim().toLowerCase()
  try{
   await env.DB.prepare('INSERT OR IGNORE INTO visits(subject, issued, observed, outcome) VALUES (?, ?, ?, ?)').bind(user.sub,user.iat,Math.floor(Date.now()/1000),allow?'allowed':'denied').run()
   if(!allow)return error(403)
   if(url.pathname.startsWith('/api/')&&url.pathname!=='/api/audit')return await api(request,env)
   if(request.method!=='GET')return error(405)
   if(url.pathname==='/api/audit'){
    if(request.headers.get('X-SubLite-UI')!=='1'||request.headers.get('Sec-Fetch-Site')!=='same-origin')return error(403)
    const {results}=await env.DB.prepare('SELECT observed,outcome FROM visits UNION ALL SELECT observed,action AS outcome FROM changes ORDER BY observed DESC LIMIT 50').all()
    return Response.json(results,{headers})
   }
   if(url.pathname==='/browser-reader.js')return browserReader(env,url,request)
   if(!['/','/SubLite.html'].includes(url.pathname))return error(404)
   const asset=new Response(html,{headers:{'Content-Type':'text/html; charset=utf-8'}})
   if(!asset.ok)return error(503)
   const response=new Response(asset.body,{headers:asset.headers})
   for(const [k,v] of Object.entries(headers))response.headers.set(k,v)
   return response
  }catch{return error(503)}
 },
 async scheduled(event,env){
  await scheduledUpdate(env,event.scheduledTime)
  if(new Date(event.scheduledTime).getUTCHours()!==3||new Date(event.scheduledTime).getUTCMinutes()!==0)return
  await env.DB.prepare('DELETE FROM changes WHERE observed < ?').bind(Math.floor(Date.now()/1000)-30*86400).run()
  await env.DB.prepare('DELETE FROM visits WHERE observed < ?').bind(Math.floor(Date.now()/1000)-30*86400).run()
  await pruneDownloads(env.DB,event.scheduledTime)
 }
}
