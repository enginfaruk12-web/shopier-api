 const crypto = require('crypto');

const FB_URL = 'https://touchgame-a2433-default-rtdb.europe-west1.firebasedatabase.app';

function normalizeEmail(raw) {
  const e = (raw || '').trim().toLowerCase();
  const parts = e.split('@');
  if (parts.length !== 2) return e;
  let [local, dom] = parts;
  if (dom === 'gmail.com' || dom === 'googlemail.com') {
    local = local.split('+')[0].replace(/\./g, '');
    dom = 'gmail.com';
  }
  return `${local}@${dom}`;
}

const DAY_MS = 86400000;
const DEFAULT_PLANS = [
  {days:7,keys:1,price:149,priceUsd:2.99},
  {days:15,keys:2,price:199,priceUsd:3.99},
  {days:30,keys:3,price:249,priceUsd:4.99},
  {days:60,keys:4,price:399,priceUsd:7.99}
];
function currencyOf(value){
  const s=String(value??'').trim().toUpperCase();
  return ['0','TRY','TL','₺'].includes(s)?'TRY':['1','USD','$'].includes(s)?'USD':'';
}
function productIdFromLink(value){
  try {
    const u=new URL(value);
    if(u.protocol!=='https:'||!/(^|\.)shopier\.com$/i.test(u.hostname))return '';
    const id=u.searchParams.get('id')||u.searchParams.get('product_id')||u.pathname.split('/').filter(Boolean).pop();
    return /^\d+$/.test(id||'')?id:'';
  }catch{return '';}
}
function detectPackage(order, configuredPlans){
  const plans=Array.isArray(configuredPlans)&&configuredPlans.length?configuredPlans:DEFAULT_PLANS;
  const currency=currencyOf(order.currency);
  const amount=Number(String(order.price??order.total??'').replace(',','.'));
  if(!currency||!Number.isFinite(amount)||amount<=0)return null;
  if(order.productcount!=null&&Number(order.productcount)!==1)return null;
  if(Array.isArray(order.chartdetails)&&(order.chartdetails.length!==1||Number(order.chartdetails[0].quantity??1)!==1))return null;
  const item=Array.isArray(order.chartdetails)?(order.chartdetails[0]||{}):{};
  const productId=String(order.productid??order.product_id??item.id??'');
  const titles=[order.productname,order.product_name,order.productName,order.title,item.title,item.name].filter(x=>typeof x==='string');
  const names=new Set(titles.flatMap(t=>[...t.matchAll(/\b(7|15|30|60)\s*(?:days?|günlük|gunluk)\b/giu)].map(x=>Number(x[1]))));
  if(names.size>1)return null;
  const valid=plans.filter(p=>p&&[7,15,30,60].includes(Number(p.days)));
  const matches=valid.filter(p=>{
    const expected=Number(currency==='USD'?(p.priceUsd??DEFAULT_PLANS.find(q=>q.days===Number(p.days)).priceUsd):p.price);
    return Number.isFinite(expected)&&expected>0&&Math.round(expected*100)===Math.round(amount*100);
  });
  const idMatches=valid.filter(p=>productId&&productId===(String(currency==='USD'?p.shopierUsdProductId??'':p.shopierProductId??'')||productIdFromLink(currency==='USD'?p.shopierUsd:p.shopier)));
  const identified=idMatches.length?idMatches:names.size?valid.filter(p=>names.has(Number(p.days))):matches;
  if(productId&&identified.length===1){const p=identified[0];const known=String(currency==='USD'?p.shopierUsdProductId??'':p.shopierProductId??'')||productIdFromLink(currency==='USD'?p.shopierUsd:p.shopier);if(known&&known!==productId)return null;}
  if(identified.length!==1||!matches.includes(identified[0])||(names.size&&!names.has(Number(identified[0].days))))return null;
  const days=Number(identified[0].days), keys=Number(identified[0].keys??DEFAULT_PLANS.find(p=>p.days===days).keys);
  if(!Number.isSafeInteger(keys)||keys<0||keys>100)return null;
  return {days,keys,currency,amount};
}
function addDays(user,days,now){
  const expiry=Number(user.expiresAt)||0;
  const base=expiry>0?Math.max(now,expiry):now+Math.max(0,Number(user.days)||0)*DAY_MS;
  user.expiresAt=base+days*DAY_MS;user.days=Math.ceil((user.expiresAt-now)/DAY_MS);
  if(!user.banned){user.active=true;user.status='active';}
}
// Server-side authentication only. Never place a service key in the website or repository.
let firebaseToken=null, firebaseTokenExpires=0, firebaseTokenRequest=null;
async function firebaseAccess(force=false){
  const raw=(process.env.FIREBASE_SERVICE_ACCOUNT_JSON||'').trim();
  if(raw){
    if(!force&&firebaseToken&&Date.now()<firebaseTokenExpires)return {token:firebaseToken};
    if(!firebaseTokenRequest)firebaseTokenRequest=(async()=>{
      const sa=JSON.parse(raw);
      if(sa.project_id!=='touchgame-a2433'||!sa.client_email||!sa.private_key)throw Error('Invalid Firebase service account configuration');
      const now=Math.floor(Date.now()/1000);
      const header=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT'})).toString('base64url');
      const payload=Buffer.from(JSON.stringify({iss:sa.client_email,scope:'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600})).toString('base64url');
      const input=header+'.'+payload;
      const assertion=input+'.'+crypto.sign('RSA-SHA256',Buffer.from(input),sa.private_key).toString('base64url');
      const r=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})});
      const j=await r.json();
      if(!r.ok||!j.access_token)throw Error('Firebase OAuth authorization failed');
      firebaseToken=j.access_token;firebaseTokenExpires=Date.now()+Math.max(0,Number(j.expires_in||3600)-120)*1000;
      return {token:firebaseToken};
    })().finally(()=>{firebaseTokenRequest=null;});
    return firebaseTokenRequest;
  }
  const secret=(process.env.FIREBASE_DB_SECRET||process.env.FIREBASE_DATABASE_AUTH||'').trim();
  if(secret)return {secret};
  throw Error('Firebase service credentials missing');
}
async function db(path,options={},retried=false){
  const auth=await firebaseAccess(retried);
  const url=new URL(FB_URL+'/'+path+'.json');
  const headers={...(options.headers||{})};
  if(auth.token)headers.Authorization='Bearer '+auth.token;
  else url.searchParams.set('auth',auth.secret);
  const response=await fetch(url.toString(),{...options,headers});
  if(response.status===401&&auth.token&&!retried)return db(path,options,true);
  if(response.status===412)return {conflict:true};
  if(!response.ok)throw Error('Firebase HTTP '+response.status);
  return {data:await response.json(),etag:response.headers.get('ETag')};
}
async function fulfill(order,orderId,buyerEmail,pkg){
  const norm=normalizeEmail(buyerEmail), marker=crypto.createHash('sha256').update(orderId).digest('hex');
  for(let i=0;i<8;i++){
    const snap=await db('users',{headers:{'X-Firebase-ETag':'true'}});
    if(!snap.etag)throw Error('Firebase ETag missing');
    const raw=snap.data, users=Array.isArray(raw)?raw.slice():{...(raw||{})};
    const keys=Object.keys(users).filter(k=>users[k]&&typeof users[k]==='object');
    if(keys.some(k=>users[k].paymentOrders?.[marker]))return;
    const matching=keys.filter(k=>normalizeEmail(users[k].email)===norm);
    if(matching.length>1)throw Error('Duplicate member email');
    let key=matching[0];
    if(key==null){
      key=String(keys.reduce((m,k)=>/^\d+$/.test(k)?Math.max(m,Number(k)):m,-1)+1);
      const nextId=keys.reduce((m,k)=>Math.max(m,Number(String(users[k].id||'').replace(/^#/,''))||0),407)+1;
      users[key]={id:'#'+nextId,name:String(order.buyername||buyerEmail.split('@')[0]).slice(0,120),email:buyerEmail,normEmail:norm,days:0,keys:0,openedOnce:false,freeKeyGiven:false,googleAuth:false,createdAt:new Date().toISOString()};
    }
    const u={...users[key]};addDays(u,pkg.days,Date.now());u.keys=(Number(u.keys)||0)+pkg.keys;
    u.paymentOrders={...(u.paymentOrders||{}),[marker]:true};users[key]=u;
    const saved=await db('users',{method:'PUT',headers:{'Content-Type':'application/json','If-Match':snap.etag},body:JSON.stringify(users)});
    if(!saved.conflict)return;
  }
  throw Error('Concurrent member update; retry');
}

function parseBody(rawBody, contentType) {
  const ct = (contentType || '').toLowerCase();

  if (ct.includes('application/json') || rawBody.trim().startsWith('{')) {
    try {
      const j = JSON.parse(rawBody);
      return { res: j.res || null, hash: j.hash || null };
    } catch (_) {}
  }

  if (ct.includes('multipart/form-data') || rawBody.includes('Content-Disposition: form-data')) {
    const getField = (name) => {
      const regex = new RegExp(`name=["']?${name}["']?[^\\r\\n]*\\r?\\n(?:[^\\r\\n]+\\r?\\n)*\\r?\\n([\\s\\S]*?)\\r?\\n--`, 'i');
      const m = rawBody.match(regex);
      return m ? m[1].trim() : null;
    };
    return { res: getField('res'), hash: getField('hash') };
  }

  const params = new URLSearchParams(rawBody);
  return { res: params.get('res'), hash: params.get('hash') };
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: 'Method Not Allowed' };
  }

  try {
    const rawBody = event.isBase64Encoded
      ? Buffer.from(event.body || '', 'base64').toString('utf8')
      : (event.body || '');

    const contentType = (event.headers || {})['content-type'] || (event.headers || {})['Content-Type'] || '';
    const { res: resB64, hash } = parseBody(rawBody, contentType);

    const osbUser = (process.env.SHOPIER_OSB_USER || '').trim();
    const osbPass = (process.env.SHOPIER_OSB_PASS || '').trim();

    if (!resB64 || !hash || !osbUser || !osbPass) {
      console.log('MISSING_PARAMETERS');
      return { statusCode: 400, body: 'missing parameters' };
    }

    const expectedHash = crypto
      .createHmac('sha256', osbPass)
      .update(resB64 + osbUser)
      .digest('hex');

    if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/i.test(hash) || !crypto.timingSafeEqual(Buffer.from(expectedHash,'hex'),Buffer.from(hash,'hex'))) {
      console.log('HASH_MISMATCH');
      return { statusCode: 403, body: 'invalid hash' };
    }

    const order = JSON.parse(Buffer.from(resB64, 'base64').toString('utf8'));
    const orderId = String(order.orderid || order.id || '');
    const buyerEmail = String(order.email || '').trim().toLowerCase();
    if (!/^[a-zA-Z0-9_-]{1,100}$/.test(orderId) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(buyerEmail)) return {statusCode:400,body:'missing order info'};
    if (String(order.istest??'0')==='1') return {statusCode:200,body:'success'};
    if (order.paymentStatus && !['paid','completed','success'].includes(String(order.paymentStatus).toLowerCase())) return {statusCode:400,body:'payment not confirmed'};
    const done=await db('processedOrders/'+orderId);
    if(done.data)return {statusCode:200,body:'success'};
    const config=await db('siteConfig/plans');
    const pkg=detectPackage(order,config.data);
    if(!pkg)return {statusCode:422,body:'unrecognized or mismatched package'};
    await fulfill(order,orderId,buyerEmail,pkg);
    await db('processedOrders/'+orderId,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({...pkg,date:new Date().toISOString()})});
    return {statusCode:200,body:'success'};
  } catch(err) {
    console.log('WEBHOOK_ERROR',err.message);
    return {statusCode:500,body:'processing failed'};
  }
};
exports.detectPackage=detectPackage;
exports.addDays=addDays;
exports.firebaseAccess=firebaseAccess;
