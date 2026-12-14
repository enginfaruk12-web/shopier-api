const crypto = require('node:crypto');
const {firebaseAccess,addDays}=require('./shopier-webhook');
const DB='https://touchgame-a2433-default-rtdb.europe-west1.firebasedatabase.app';
const PROJECT='touchgame-a2433', DAY=86400000;
const ORIGIN='https://touchgame-cs2.netlify.app';
const DEFAULT=[
 {id:'bronze',cost:1,items:[{label:'7 GÜN',days:7,chance:1,rarity:'red',tag:'Covert'},{label:'3 GÜN',days:3,chance:24,rarity:'purp',tag:'Classified'},{label:'1 GÜN',days:1,chance:65,rarity:'blue',tag:'Standart'},{label:'BOŞ',days:0,chance:10,rarity:'gray',tag:'Tekrar Dene'}]},
 {id:'silver',cost:2,items:[{label:'15 GÜN',days:15,chance:1,rarity:'red',tag:'Covert'},{label:'7 GÜN',days:7,chance:9,rarity:'red',tag:'Covert'},{label:'3 GÜN',days:3,chance:40,rarity:'purp',tag:'Classified'},{label:'1 GÜN',days:1,chance:50,rarity:'blue',tag:'Standart'}]},
 {id:'gold',cost:3,items:[{label:'60 GÜN VIP',days:60,chance:5,rarity:'gold',tag:'Legendary'},{label:'30 GÜN',days:30,chance:10,rarity:'red',tag:'Covert'},{label:'7 GÜN',days:7,chance:85,rarity:'red',tag:'Covert'}]}
];
const headers={'Access-Control-Allow-Origin':ORIGIN,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'Authorization, Content-Type','Cache-Control':'no-store','Content-Type':'application/json'};
const fail=(status,message)=>Object.assign(new Error(message),{status});
const reply=(statusCode,body)=>({statusCode,headers,body:JSON.stringify(body)});
async function verify(token){
 if(typeof token!=='string'||token.length>10000)throw fail(401,'Invalid session');
 const parts=token.split('.');if(parts.length!==3)throw fail(401,'Invalid session');
 let h,p;try{h=JSON.parse(Buffer.from(parts[0],'base64url'));p=JSON.parse(Buffer.from(parts[1],'base64url'));}catch{throw fail(401,'Invalid session');}
 const now=Math.floor(Date.now()/1000);
 if(h.alg!=='RS256'||typeof h.kid!=='string'||p.aud!==PROJECT||p.iss!=='https://securetoken.google.com/'+PROJECT||typeof p.sub!=='string'||!p.sub||p.sub.length>128||!Number.isFinite(p.exp)||p.exp<=now||!Number.isFinite(p.iat)||p.iat>now+60)throw fail(401,'Invalid session');
 const res=await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com');
 if(!res.ok)throw fail(503,'Authentication unavailable');
 const cert=(await res.json())[h.kid];
 if(typeof cert!=='string'||!crypto.verify('RSA-SHA256',Buffer.from(parts[0]+'.'+parts[1]),cert,Buffer.from(parts[2],'base64url')))throw fail(401,'Invalid session');
 return p;
}
async function db(path,options={},query=null,retry=false){
 const auth=await firebaseAccess(retry),url=new URL(DB+'/'+path+'.json'),h={...(options.headers||{})};
 if(auth.token)h.Authorization='Bearer '+auth.token;else url.searchParams.set('auth',auth.secret);
 for(const [k,v] of Object.entries(query||{}))url.searchParams.set(k,v);
 const r=await fetch(url,{...options,headers:h});
 if(r.status===401&&auth.token&&!retry)return db(path,options,query,true);
 if(r.status===412)return {conflict:true};
 if(!r.ok)throw fail(503,'Membership database unavailable');
 return {data:await r.json(),etag:r.headers.get('ETag')};
}
function eligible(u){return u.banned!==true&&u.active!==false&&!['banned','inactive','pasif','passive'].includes(String(u.status||'').toLowerCase());}
function migrate(u,now){
 if(!eligible(u))return false;
 const raw=u.expiresAt;
 if(raw!==undefined&&raw!==null&&raw!==''&&Number(raw)!==0)return false;
 const days=Number(u.days);
 if(!Number.isFinite(days)||days<=0||days>36500)return false;
 u.expiresAt=now+days*DAY;return true;
}
function select(cs,first){
 if(first)return {label:'1 GÜN',days:1,chance:100,rarity:'blue',tag:'İlk Deneme'};
 const items=cs.items;
 if(!Array.isArray(items)||!items.length||items.length>100||items.some(x=>!x||!Number.isInteger(x.days)||x.days<0||x.days>3650||!Number.isFinite(x.chance)||x.chance<0||typeof x.label!=='string'))throw fail(503,'Invalid case configuration');
 const total=items.reduce((a,x)=>a+x.chance,0);if(!Number.isFinite(total)||total<=0)throw fail(503,'Invalid case configuration');
 let n=crypto.randomInt(2**32)/2**32*total;
 for(const x of items){n-=x.chance;if(n<0)return x;}
 return items[items.length-1];
}
async function operation(claims,b){
 const uid=claims.sub;
 const rows=(await db('users',{}, {orderBy:JSON.stringify('authUid'),equalTo:JSON.stringify(uid)})).data||{};
 const keys=Object.keys(rows).filter(k=>rows[k]?.authUid===uid);
 if(keys.length!==1)throw fail(409,'Membership not linked or duplicated');
 const path='users/'+encodeURIComponent(keys[0]);
 let cs;
 if(b.action==='spin'){
  if(claims.email_verified!==true)throw fail(403,'Verify email first');
  if(typeof b.requestId!=='string'||!/^[a-f0-9-]{36}$/i.test(b.requestId))throw fail(400,'Invalid request');
  const cfg=(await db('siteConfig/cases')).data;
  const cases=Array.isArray(cfg)?cfg:cfg&&typeof cfg==='object'?Object.values(cfg):DEFAULT;
  cs=cases.find(x=>x?.id===b.caseId);
  if(!cs||!Number.isInteger(cs.cost)||cs.cost<=0||cs.cost>100)throw fail(400,'Invalid case');
 }
 for(let i=0;i<8;i++){
  const snap=await db(path,{headers:{'X-Firebase-ETag':'true'}});
  const u=snap.data;
  if(!u||u.authUid!==uid||!snap.etag)throw fail(409,'Membership changed');
  if(!eligible(u))throw fail(403,'Membership inactive');
  const now=Date.now(),changed=migrate(u,now);
  if(b.action==='status'){
   if(changed){const r=await db(path,{method:'PUT',headers:{'Content-Type':'application/json','If-Match':snap.etag},body:JSON.stringify(u)});if(r.conflict)continue;}
   return {expiresAt:Number(u.expiresAt)||0,days:Math.ceil(Math.max(0,(Number(u.expiresAt)||0)-now)/DAY)};
  }
  const prev=u.caseRequests?.[b.requestId];if(prev)return {win:prev};
  if(!Number.isInteger(Number(u.keys))||Number(u.keys)<cs.cost)throw fail(409,'Insufficient keys');
  const selected=select(cs,!u.openedOnce),win={label:selected.label,days:selected.days,rarity:String(selected.rarity||'blue'),tag:String(selected.tag||'')};
  u.keys=Number(u.keys)-cs.cost;u.openedOnce=true;
  if(win.days>0)addDays(u,win.days,now);
  else {u.expiresAt=Number(u.expiresAt)||0;u.days=Math.ceil(Math.max(0,u.expiresAt-now)/DAY);}
  u.caseRequests={...(u.caseRequests||{}),[b.requestId]:win};
  const r=await db(path,{method:'PUT',headers:{'Content-Type':'application/json','If-Match':snap.etag},body:JSON.stringify(u)});
  if(!r.conflict)return {win};
 }
 throw fail(409,'Concurrent update; retry same request');
}
exports.handler=async(event)=>{
 if(event.httpMethod==='OPTIONS')return reply(204,{});
 if(event.httpMethod!=='POST')return reply(405,{error:'Method not allowed'});
 try{
  const auth=event.headers?.authorization||event.headers?.Authorization||'';
  if(!auth.startsWith('Bearer '))throw fail(401,'Authentication required');
  let b;try{b=JSON.parse(event.body||'{}');}catch{throw fail(400,'Invalid JSON');}
  if(!b||!['status','spin'].includes(b.action))throw fail(400,'Invalid action');
  return reply(200,await operation(await verify(auth.slice(7)),b));
 }catch(e){return reply(e.status||503,{error:e.status?e.message:'Membership service unavailable'});}
};
exports.migrate=migrate;exports.select=select;exports.eligible=eligible;
