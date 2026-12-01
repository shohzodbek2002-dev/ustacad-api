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
// TODO: haqiqiy bazaga almashtiring (to'lov tasdiqlangan foydalanuvchilar)
const isPro = async (userId) => new Set((process.env.PRO_USERS || '').split(',')).has(String(userId));

// 1) Pro tekshiruv: 7 kunlik token beradi (oflayn kesh muammosini ham yopadi)
app.post('/api/token', async (req, res) => {
  const uid = req.body && req.body.userId; if (!uid || !(await isPro(uid))) return res.status(402).json({ pro: false });
  res.json({ pro: true, token: sign({ uid, exp: Date.now() + 7 * 864e5 }) });
});
// 2) Pullik eksport: token bo'lmasa natija berilmaydi (qulf serverda)
app.post('/api/export/:kind', (req, res) => {
  const p = verify((req.get('Authorization') || '').replace('Bearer ', '')); if (!p) return res.status(401).json({ error: 'Pro token kerak' });
  const mods = req.body && req.body.mods; if (!Array.isArray(mods) || mods.length > 500) return res.status(400).json({ error: 'Noto‘g‘ri loyiha' });
  // Bu yerda DXF/PDF/G-code ni yarating (mijozdagi generatorlarni serverga ko'chiring) va qaytaring:
  res.json({ ok: true, kind: req.params.kind, modules: mods.length });
});
app.listen(process.env.PORT || 3000);
