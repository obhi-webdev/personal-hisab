// Personal Hisab — private sync API (Vercel serverless + Upstash Redis). No dependencies.
const crypto = require('crypto');
const U = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const T = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const SETUP = process.env.HISAB_SETUP_CODE;

async function R(...a) {
  const r = await fetch(U, { method: 'POST', headers: { Authorization: 'Bearer ' + T, 'Content-Type': 'application/json' }, body: JSON.stringify(a) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
const sha256buf = s => crypto.createHash('sha256').update(s).digest();
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) { let bits = '', out = ''; for (const b of buf) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i + 5 <= bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)]; return out; }
function b32dec(s) { let bits = ''; for (const c of String(s).toUpperCase()) { const v = B32.indexOf(c); if (v >= 0) bits += v.toString(2).padStart(5, '0'); } const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); }
function totp(secret, step) { const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(step)); const h = crypto.createHmac('sha1', b32dec(secret)).update(buf).digest(); const o = h[h.length - 1] & 15; return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); }
function totpOk(secret, code) { const s = Math.floor(Date.now() / 30000); code = String(code || '').replace(/\s/g, ''); return /^\d{6}$/.test(code) && [-1, 0, 1].some(d => eq(totp(secret, s + d), code)); }
const ipKey = req => 'hisab:fail:' + sha((req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'x');
async function limited(req) { return +(await R('GET', ipKey(req)) || 0) >= 8; }
async function fail(req) { const k = ipKey(req); await R('INCR', k); await R('EXPIRE', k, 900); }

const b64u = buf => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = s => Buffer.from(String(s || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const originOf = req => String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim() + '://' + hostOf(req);
const hostOf = req => String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
async function newSession(user, days) { const tok = crypto.randomBytes(32).toString('hex'); await R('SET', 'hisab:sess:' + sha(tok), JSON.stringify({ ver: user.ver || 1, at: Date.now() }), 'EX', days * 86400); return tok; }
const dhakaDay = () => new Date(Date.now() + 6 * 3600e3).toISOString().slice(0, 10);

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    if (!U || !T) return res.status(503).json({ error: 'not_configured' });
    if (req.method !== 'POST') return res.status(405).json({ error: 'method' });
    const b = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const op = b.op;
    const raw = await R('GET', 'hisab:user');
    const user = raw ? JSON.parse(raw) : null;

    if (op === 'status') return res.json({ hasUser: !!user, setupNeeded: !user, setupEnabled: !!SETUP, passkey: !!(user && user.pk && user.pk.length) });

    if (op === 'setup') {
      if (user) return res.status(409).json({ error: 'exists' });
      if (await limited(req)) return res.status(429).json({ error: 'too_many' });
      if (!SETUP || !eq(String(b.code || '').trim(), SETUP)) { await fail(req); return res.status(403).json({ error: 'bad_code' }); }
      const un = String(b.username || '').trim().toLowerCase();
      if (un.length < 3 || String(b.password || '').length < 8) return res.status(400).json({ error: 'weak' });
      const salt = crypto.randomBytes(16).toString('hex');
      await R('SET', 'hisab:user', JSON.stringify({ username: un, salt, hash: hashPw(b.password, salt), totp: null, ver: 1 }), 'NX');
      return res.json({ ok: true });
    }


    // ---- passkey (Face ID / fingerprint) login ----
    if (op === 'pk-login-start') {
      if (!user || !(user.pk || []).length) return res.status(404).json({ error: 'none' });
      const ch = b64u(crypto.randomBytes(32));
      await R('SET', 'hisab:pkch:' + ch, '1', 'EX', 300);
      return res.json({ challenge: ch, rpId: hostOf(req).split(':')[0], allow: user.pk.map(k => k.id) });
    }
    if (op === 'pk-login') {
      if (!user || !(user.pk || []).length) return res.status(404).json({ error: 'none' });
      if (await limited(req)) return res.status(429).json({ error: 'too_many' });
      const cred = user.pk.find(k => k.id === b.id);
      const cdj = fromB64u(b.clientDataJSON), ad = fromB64u(b.authenticatorData), sig = fromB64u(b.signature);
      let cd; try { cd = JSON.parse(cdj.toString('utf8')); } catch (e) { cd = {}; }
      const host = hostOf(req), rp = host.split(':')[0];
      const chOk = cd.challenge && await R('GET', 'hisab:pkch:' + cd.challenge);
      if (cd.challenge) await R('DEL', 'hisab:pkch:' + cd.challenge);
      const ok = cred && chOk && cd.type === 'webauthn.get' && cd.origin === originOf(req) && ad.length >= 37 &&
        eq(ad.slice(0, 32).toString('hex'), sha256buf(rp).toString('hex')) && (ad[32] & 1) &&
        crypto.verify('sha256', Buffer.concat([ad, sha256buf(cdj)]), { key: Buffer.from(cred.spki, 'base64'), format: 'der', type: 'spki', dsaEncoding: 'der' }, sig);
      if (!ok) { await fail(req); return res.status(401).json({ error: 'bad_passkey' }); }
      const days = b.keep ? 30 : 1; const tok = await newSession(user, days); await R('DEL', ipKey(req));
      return res.json({ token: tok, days });
    }
    if (op === 'login') {
      if (!user) return res.status(409).json({ error: 'no_user' });
      if (await limited(req)) return res.status(429).json({ error: 'too_many' });
      const okU = eq(String(b.username || '').trim().toLowerCase(), user.username);
      const okP = eq(hashPw(String(b.password || ''), user.salt), user.hash);
      if (!okU || !okP) { await fail(req); return res.status(401).json({ error: 'bad_login' }); }
      if (user.totp) {
        if (!b.code) return res.json({ need2fa: true });
        if (!totpOk(user.totp, b.code)) { await fail(req); return res.status(401).json({ error: 'bad_code' }); }
      }
      const tok = crypto.randomBytes(32).toString('hex'), days = b.keep ? 30 : 1;
      await R('SET', 'hisab:sess:' + sha(tok), JSON.stringify({ ver: user.ver || 1, at: Date.now() }), 'EX', days * 86400);
      await R('DEL', ipKey(req));
      return res.json({ token: tok, days });
    }

    // everything below needs a valid session
    const tok = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const sraw = tok && user ? await R('GET', 'hisab:sess:' + sha(tok)) : null;
    const sess = sraw ? JSON.parse(sraw) : null;
    if (!sess || (sess.ver || 1) !== (user.ver || 1)) return res.status(401).json({ error: 'auth' });


    if (op === 'pk-reg-start') {
      const ch = b64u(crypto.randomBytes(32));
      await R('SET', 'hisab:pkreg:' + ch, '1', 'EX', 300);
      return res.json({ challenge: ch, rpId: hostOf(req).split(':')[0], userId: b64u(sha256buf('hisab:' + user.username).slice(0, 16)), name: user.username, exclude: (user.pk || []).map(k => k.id) });
    }
    if (op === 'pk-reg') {
      const cdj = fromB64u(b.clientDataJSON); let cd; try { cd = JSON.parse(cdj.toString('utf8')); } catch (e) { cd = {}; }
      const chOk = cd.challenge && await R('GET', 'hisab:pkreg:' + cd.challenge);
      if (cd.challenge) await R('DEL', 'hisab:pkreg:' + cd.challenge);
      if (!chOk || cd.type !== 'webauthn.create' || cd.origin !== originOf(req)) return res.status(400).json({ error: 'bad' });
      if (!b.id || !b.spki || ![-7, -257].includes(+b.alg)) return res.status(400).json({ error: 'unsupported' });
      try { crypto.createPublicKey({ key: fromB64u(b.spki), format: 'der', type: 'spki' }); } catch (e) { return res.status(400).json({ error: 'bad_key' }); }
      user.pk = (user.pk || []).filter(k => k.id !== b.id).concat([{ id: String(b.id), spki: fromB64u(b.spki).toString('base64'), alg: +b.alg, name: String(b.name || 'Device').slice(0, 40), at: Date.now() }]).slice(-6);
      await R('SET', 'hisab:user', JSON.stringify(user));
      return res.json({ ok: true, count: user.pk.length });
    }
    if (op === 'pk-clear') { user.pk = []; await R('SET', 'hisab:user', JSON.stringify(user)); return res.json({ ok: true }); }


    // ---- voice to text (OpenAI) ----
    if (op === 'stt') {
      const key = process.env.OPENAI_API_KEY;
      if (!key) return res.status(501).json({ error: 'no_ai' });
      const day = 'hisab:ai:' + dhakaDay(); const n = await R('INCR', day); await R('EXPIRE', day, 172800);
      if (n > 300) return res.status(429).json({ error: 'ai_limit' });
      const m = /^data:(audio\/[\w.+-]+)[^,]*?;base64,(.+)$/.exec(String(b.audio || ''));
      if (!m || m[2].length > 4000000) return res.status(400).json({ error: 'bad_audio' });
      const buf = Buffer.from(m[2], 'base64'), mt = m[1];
      const ext = /mp4|m4a|aac/.test(mt) ? 'm4a' : /ogg/.test(mt) ? 'ogg' : /wav/.test(mt) ? 'wav' : /mpeg|mp3/.test(mt) ? 'mp3' : 'webm';
      const fd = new FormData();
      fd.append('file', new Blob([buf], { type: mt }), 'voice.' + ext);
      fd.append('model', process.env.OPENAI_STT_MODEL || 'gpt-4o-mini-transcribe');
      fd.append('prompt', 'Bangladeshi personal money note in Bengali, Banglish or English. টাকা, বিকাশ, নগদ, বাজার, ধার, ক্যাশ, ব্যাংক, taka, bKash, Nagad, bazar, dhar, cash.');
      const r = await fetch('https://api.openai.com/v1/audio/transcriptions', { method: 'POST', headers: { Authorization: 'Bearer ' + key }, body: fd });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) return res.status(502).json({ error: 'stt_failed', detail: String((j.error && j.error.message) || '').slice(0, 200) });
      return res.json({ text: String(j.text || '').slice(0, 1000) });
    }
    // ---- AI (OpenAI) ----
    if (op === 'ai') {
      const key = process.env.OPENAI_API_KEY;
      if (!key) return res.status(501).json({ error: 'no_ai' });
      const day = 'hisab:ai:' + dhakaDay(); const n = await R('INCR', day); await R('EXPIRE', day, 172800);
      if (n > 300) return res.status(429).json({ error: 'ai_limit' });
      const prompt = String(b.prompt || '').slice(0, 14000), img = String(b.image || '');
      if (img && (!/^data:image\/(jpeg|png|webp);base64,/.test(img) || img.length > 3000000)) return res.status(400).json({ error: 'bad_image' });
      const content = img ? [{ type: 'text', text: prompt }, { type: 'image_url', image_url: { url: img, detail: 'high' } }] : prompt;
      const r = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: process.env.OPENAI_MODEL || 'gpt-4o-mini', messages: [{ role: 'system', content: 'You are a careful bookkeeping assistant. Reply with a single JSON object only.' }, { role: 'user', content }], response_format: { type: 'json_object' }, temperature: 0 }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) return res.status(502).json({ error: 'ai_failed', detail: String((j.error && j.error.message) || '').slice(0, 200) });
      try { return res.json(JSON.parse(j.choices[0].message.content)); } catch (e) { return res.status(502).json({ error: 'ai_bad_json' }); }
    }
    if (op === 'logout') { await R('DEL', 'hisab:sess:' + sha(tok)); return res.json({ ok: true }); }
    if (op === 'logout-all') { user.ver = (user.ver || 1) + 1; await R('SET', 'hisab:user', JSON.stringify(user)); return res.json({ ok: true }); }
    if (op === 'me') return res.json({ username: user.username, twofa: !!user.totp, passkeys: (user.pk || []).length, ai: !!process.env.OPENAI_API_KEY });

    if (op === 'get') { const v = await R('GET', 'hisab:data'); return res.json(v ? JSON.parse(v) : { items: null, rev: 0 }); }

    if (op === 'put') {
      const cur = JSON.parse(await R('GET', 'hisab:data') || '{"rev":0,"items":null}');
      if ((b.base | 0) !== (cur.rev | 0)) return res.status(409).json(cur);
      if (!b.items || typeof b.items !== 'object' || Array.isArray(b.items)) return res.status(400).json({ error: 'bad' });
      const next = { items: b.items, rev: (cur.rev | 0) + 1, at: Date.now() };
      const js = JSON.stringify(next);
      await R('SET', 'hisab:data', js);
      const d = dhakaDay();
      await R('SET', 'hisab:backup:' + d, js);
      await R('SADD', 'hisab:backups', d);
      const days = ((await R('SMEMBERS', 'hisab:backups')) || []).sort();
      for (const old of days.slice(0, -30)) { await R('DEL', 'hisab:backup:' + old); await R('SREM', 'hisab:backups', old); }
      return res.json({ rev: next.rev, at: next.at });
    }


    if (op === 'wipe') {
      if (!eq(hashPw(String(b.password || ''), user.salt), user.hash) || (user.totp && !totpOk(user.totp, b.code))) return res.status(401).json({ error: 'bad' });
      const curS = await R('GET', 'hisab:data');
      const cur = JSON.parse(curS || '{"rev":0,"items":null}');
      if (curS) await R('SET', 'hisab:backup:before-erase', curS, 'EX', 60 * 60 * 24 * 30);
      const items = {};
      const st = cur.items && cur.items.settings;
      if (b.keepLook !== false && st) { const k = { ...st }; delete k.mLevel; delete k.goalsDone; items.settings = k; }
      const next = { items, rev: (cur.rev | 0) + 1, at: Date.now() };
      await R('SET', 'hisab:data', JSON.stringify(next));
      return res.json({ rev: next.rev, items });
    }
    if (op === 'backups') { const days = ((await R('SMEMBERS', 'hisab:backups')) || []).sort().reverse(); if (await R('EXISTS', 'hisab:backup:before-erase')) days.unshift('before-erase'); return res.json({ days }); }
    if (op === 'backup') {
      if (!/^(\d{4}-\d\d-\d\d|before-erase)$/.test(b.day || '')) return res.status(400).json({ error: 'bad' });
      const v = await R('GET', 'hisab:backup:' + b.day);
      return res.json(v ? JSON.parse(v) : { items: null });
    }

    if (op === '2fa-start') {
      const sec = b32enc(crypto.randomBytes(20));
      await R('SET', 'hisab:totp-pending', sec, 'EX', 600);
      return res.json({ secret: sec, url: `otpauth://totp/Personal%20Hisab:${encodeURIComponent(user.username)}?secret=${sec}&issuer=Personal%20Hisab&digits=6&period=30` });
    }
    if (op === '2fa-enable') {
      const sec = await R('GET', 'hisab:totp-pending');
      if (!sec || !totpOk(sec, b.code)) return res.status(400).json({ error: 'bad_code' });
      user.totp = sec; await R('SET', 'hisab:user', JSON.stringify(user)); await R('DEL', 'hisab:totp-pending');
      return res.json({ ok: true });
    }
    if (op === '2fa-disable') {
      if (!eq(hashPw(String(b.password || ''), user.salt), user.hash) || (user.totp && !totpOk(user.totp, b.code))) return res.status(401).json({ error: 'bad' });
      user.totp = null; await R('SET', 'hisab:user', JSON.stringify(user));
      return res.json({ ok: true });
    }
    if (op === 'password') {
      if (!eq(hashPw(String(b.old || ''), user.salt), user.hash)) return res.status(401).json({ error: 'bad' });
      if (String(b.password || '').length < 8) return res.status(400).json({ error: 'weak' });
      user.salt = crypto.randomBytes(16).toString('hex'); user.hash = hashPw(b.password, user.salt); user.ver = (user.ver || 1) + 1;
      await R('SET', 'hisab:user', JSON.stringify(user));
      const t2 = crypto.randomBytes(32).toString('hex');
      await R('SET', 'hisab:sess:' + sha(t2), JSON.stringify({ ver: user.ver, at: Date.now() }), 'EX', 30 * 86400);
      return res.json({ ok: true, token: t2 });
    }
    return res.status(400).json({ error: 'op' });
  } catch (e) {
    return res.status(500).json({ error: 'server' });
  }
};
