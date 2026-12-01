// UstaCAD Pro serveri (namuna). Ishga tushirish: npm i express && TOKEN_SECRET=uzun_sir node ustacad-server.js
// Maqsad: Pro funksiya (eksport) faqat serverda tekshirilgan, muddatli imzolangan token bilan ishlasin.
const express = require('express'), crypto = require('crypto');
const SECRET = process.env.TOKEN_SECRET; if (!SECRET) throw new Error('TOKEN_SECRET kerak');
const app = express(); app.use(express.json({ limit: '5mb' }));
app.use((req, res, next) => { res.set({ 'Access-Control-Allow-Origin': process.env.ORIGIN || '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization' }); req.method === 'OPTIONS' ? res.sendStatus(204) : next(); });

const b64 = b => Buffer.from(b).toString('base64url');
const sign = p => { const body = b64(JSON.stringify(p)); return body + '.' + crypto.createHmac('sha256', SECRET).update(body).digest('base64url'); };
function verify(tok) {
  const [body, sig] = String(tok || '').split('.'); if (!body || !sig) return null;
  const ok = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  if (sig.length !== ok.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(ok))) return null;
  const p = JSON.parse(Buffer.from(body, 'base64url')); return p.exp > Date.now() ? p : null;
}
// Pro ro'yxati: Render'da PRO_USERS=123456789,987654321 (Telegram raqamli ID lar). Keyin bazaga almashtiring.
const isPro = async (userId) => new Set((process.env.PRO_USERS || '').split(',').map(x => x.trim())).has(String(userId));

// Telegram Mini App initData imzosini tekshiradi (BOT_TOKEN kerak). ID ni soxtalashtirib bo'lmaydi.
function tgUser(initData) {
  const BOT = process.env.BOT_TOKEN; if (!BOT || !initData) return null;
  const params = new URLSearchParams(initData), hash = params.get('hash'); if (!hash) return null;
  params.delete('hash');
  const check = [...params.entries()].map(([k, v]) => k + '=' + v).sort().join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(BOT).digest();
  const calc = crypto.createHmac('sha256', secret).update(check).digest('hex');
  if (calc.length !== hash.length || !crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(hash))) return null;
  if (Date.now() / 1000 - Number(params.get('auth_date') || 0) > 86400) return null; // 24 soatdan eski bo'lmasin
  try { return JSON.parse(params.get('user')); } catch (e) { return null; }
}

// 1) Pro tekshiruv: imzosi tasdiqlangan Telegram foydalanuvchisiga 7 kunlik token beradi
app.post('/api/token', async (req, res) => {
  const u = tgUser(req.body && req.body.initData);
  if (!u || !u.id) return res.status(401).json({ pro: false, error: 'Telegram orqali oching' });
  if (!(await isPro(u.id))) return res.status(402).json({ pro: false });
  res.json({ pro: true, token: sign({ uid: u.id, exp: Date.now() + 7 * 864e5 }) });
});
// 2) Pullik eksport: token bo'lmasa natija berilmaydi (qulf serverda)
app.post('/api/export/:kind', (req, res) => {
  const p = verify((req.get('Authorization') || '').replace('Bearer ', '')); if (!p) return res.status(401).json({ error: 'Pro token kerak' });
  const mods = req.body && req.body.mods; if (!Array.isArray(mods) || mods.length > 500) return res.status(400).json({ error: 'Noto‘g‘ri loyiha' });
  // Bu yerda DXF/PDF/G-code ni yarating (mijozdagi generatorlarni serverga ko'chiring) va qaytaring:
  res.json({ ok: true, kind: req.params.kind, modules: mods.length });
});
app.listen(process.env.PORT || 3000);
