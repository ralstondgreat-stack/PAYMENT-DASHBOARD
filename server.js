import express from 'express';
import pg from 'pg';
import { createRemoteJWKSet, jwtVerify } from 'jose';

const { FIREBASE_PROJECT_ID: PID, ADMIN_UID, DATABASE_URL, PORT = 3000 } = process.env;
if (!PID || !ADMIN_UID || !DATABASE_URL) { console.error('Set FIREBASE_PROJECT_ID, ADMIN_UID, DATABASE_URL'); process.exit(1); }

const pool = new pg.Pool({ connectionString: DATABASE_URL, ssl: DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false } });
await pool.query(`CREATE TABLE IF NOT EXISTS payments (
  uid text NOT NULL, request_id text NOT NULL, method text, sender_name text, reference text,
  amount text, currency text, status text NOT NULL, created_at bigint, reviewed_at bigint, reviewed_by text,
  synced_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (uid, request_id))`);

const JWKS = createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));
async function admin(req, res, next) {
  try {
    const t = (req.headers.authorization || '').replace(/^Bearer /, '');
    const { payload } = await jwtVerify(t, JWKS, { issuer: `https://securetoken.google.com/${PID}`, audience: PID });
    if (payload.sub !== ADMIN_UID) throw new Error('not admin');
    next();
  } catch { res.status(401).json({ error: 'unauthorized' }); }
}

const app = express();
app.use(express.json({ limit: '10kb' }));
app.get('/health', (_, res) => res.send('ok'));

app.post('/payments', admin, async (req, res) => {
  const b = req.body || {};
  const s = (v, n = 200) => (v == null ? null : String(v).slice(0, n));
  if (!b.uid || !b.requestId || !['pending', 'approved', 'rejected'].includes(b.status)) return res.status(400).json({ error: 'invalid record' });
  await pool.query(
    `INSERT INTO payments (uid, request_id, method, sender_name, reference, amount, currency, status, created_at, reviewed_at, reviewed_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
     ON CONFLICT (uid, request_id) DO UPDATE SET status=$8, reviewed_at=$10, reviewed_by=$11, synced_at=now()`,
    [s(b.uid), s(b.requestId), s(b.method), s(b.senderName), s(b.reference), s(b.amount), s(b.currency, 10), b.status, Number(b.createdAt) || null, Number(b.reviewedAt) || null, s(b.reviewedBy)]);
  res.json({ ok: true });
});

app.get('/payments', admin, async (req, res) => {
  const r = await pool.query('SELECT * FROM payments ORDER BY created_at DESC NULLS LAST LIMIT 500');
  res.json(r.rows);
});

app.listen(PORT, () => console.log('payments-sync on ' + PORT));
