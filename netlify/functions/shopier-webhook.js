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

function detectPackage(order) {
  const text = JSON.stringify(order).toLowerCase();
  const price = Number(order.price || order.total || 0);

  if (text.includes('60 günlük') || text.includes('60 gunluk') || price >= 350) {
    return { days: 60, keys: 4 };
  }
  if (text.includes('30 günlük') || text.includes('30 gunluk') || (price >= 220 && price < 350)) {
    return { days: 30, keys: 3 };
  }
  if (text.includes('15 günlük') || text.includes('15 gunluk') || (price >= 175 && price < 220)) {
    return { days: 15, keys: 2 };
  }
  if (text.includes('7 günlük') || text.includes('7 gunluk') || (price >= 100 && price < 175)) {
    return { days: 7, keys: 1 };
  }
  return { days: 7, keys: 1 };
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

    const contentType = event.headers['content-type'] || event.headers['Content-Type'] || '';
    const { res: resB64, hash } = parseBody(rawBody, contentType);

    const osbUser = (process.env.SHOPIER_OSB_USER || '').trim();
    const osbPass = (process.env.SHOPIER_OSB_PASS || '').trim();

    if (!resB64 || !hash || !osbUser || !osbPass) {
      console.log('MISSING:', {
        hasRes: !!resB64,
        hasHash: !!hash,
        contentType,
        preview: rawBody.slice(0, 200)
      });
      return { statusCode: 400, body: 'missing parameters' };
    }

    const expectedHash = crypto
      .createHmac('sha256', osbPass)
      .update(resB64 + osbUser)
      .digest('hex');

    if (expectedHash.toLowerCase() !== hash.toLowerCase()) {
      console.log('HASH_MISMATCH');
      return { statusCode: 403, body: 'invalid hash' };
    }

    const order = JSON.parse(Buffer.from(resB64, 'base64').toString('utf8'));
    const orderId = String(order.orderid || order.id || '');
    const buyerEmail = (order.email || '').trim().toLowerCase();

    if (!orderId || !buyerEmail) {
      console.log('MISSING_ORDER_INFO:', { orderId, buyerEmail });
      return { statusCode: 400, body: 'missing order info' };
    }

    const checkRes = await fetch(`${FB_URL}/processedOrders/${orderId}.json`);
    const alreadyDone = await checkRes.json();
    if (alreadyDone) {
      console.log('ALREADY_PROCESSED:', orderId);
      return { statusCode: 200, body: 'success' };
    }

    const pkg = detectPackage(order);
    const norm = normalizeEmail(buyerEmail);

    const usersRes = await fetch(`${FB_URL}/users.json`);
    let users = await usersRes.json();
    if (!Array.isArray(users)) users = [];

    let found = false;
    for (let i = 0; i < users.length; i++) {
      if (normalizeEmail(users[i].email) === norm) {
        users[i].days = (Number(users[i].days) || 0) + pkg.days;
        users[i].keys = (Number(users[i].keys) || 0) + pkg.keys;
        found = true;
        break;
      }
    }

    if (!found) {
      users.push({
        id: '#' + (408 + users.length),
        name: order.buyername || buyerEmail.split('@')[0],
        email: buyerEmail,
        normEmail: norm,
        pw: '',
        days: pkg.days,
        keys: pkg.keys,
        openedOnce: false,
        verified: true,
        freeKeyGiven: false,
        googleAuth: false,
        createdAt: new Date().toLocaleDateString('tr-TR')
      });
    }

    await fetch(`${FB_URL}/users.json`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(users)
    });

    await fetch(`${FB_URL}/processedOrders/${orderId}.json`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: buyerEmail,
        days: pkg.days,
        keys: pkg.keys,
        date: new Date().toISOString()
      })
    });

    console.log('SUCCESS:', orderId, buyerEmail, pkg);
    return { statusCode: 200, body: 'success' };
  } catch (err) {
    console.log('ERROR:', err.message);
    return { statusCode: 500, body: 'error: ' + err.message };
  }
};
