'use strict';
/**
 * whatsapp-proxy — hardened
 *
 * Security model (fail closed):
 *  - Every privileged route (/send, /qr, /status) requires WHATSAPP_PROXY_TOKEN
 *    (min 32 random chars) in `Authorization: Bearer <token>` or
 *    `X-Auth-Token: <token>`. If the token is NOT configured, every
 *    privileged route answers 503 — the server never works open.
 *  - /qr is auth-only, one-time per QR, no-store, and can be disabled
 *    entirely with QR_ENABLED=0.
 *  - /lids is REMOVED (it exposed the LID -> phone mapping).
 *  - /health is public but minimal: no QR flag, no LID counts.
 *  - CORS is an allowlist (Eomil domains + ALLOWED_ORIGINS), never `*`.
 *  - Webhook URLs live only in env, are signed with HMAC-SHA256 when
 *    WEBHOOK_HMAC_SECRET is set, and are sent to ONE destination by
 *    default. Fan-out to two destinations is a privacy leak and needs
 *    explicit WEBHOOK_FANOUT=1.
 *  - No message text and no full phone numbers are ever logged.
 *    Logs carry only a truncated hash of the chat id + lengths.
 */
const crypto = require('crypto');
const fetch = require('node-fetch');
const { default: makeWASocket, useMultiFileAuthState, DisconnectReason } = require('@whiskeysockets/baileys');
const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const qrcode = require('qrcode');
const pino = require('pino');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // Fly.io terminates TLS in front of us
app.use(helmet({
  // The /qr page is a tiny same-origin HTML fragment; keep CSP strict.
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      imgSrc: ["'self'", 'data:'],
      styleSrc: ["'unsafe-inline'"],
      baseUri: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
  crossOriginEmbedderPolicy: false,
  frameguard: { action: 'deny' },
}));
app.use(express.json({ limit: '16kb' }));

// ── Config (env only — nothing secret is hardcoded) ──────────────────────────
const PORT = process.env.PORT || 3000;
const TOKEN = process.env.WHATSAPP_PROXY_TOKEN || '';
const TOKEN_CONFIGURED = typeof TOKEN === 'string' && TOKEN.length >= 32;
const QR_ENABLED = process.env.QR_ENABLED !== '0';
const WEBHOOK_HMAC_SECRET = process.env.WEBHOOK_HMAC_SECRET || '';
// One primary destination. Legacy per-client names are still honoured as
// env, but they are NOT both used: see webhookTargets() below.
const WEBHOOK_URL = process.env.GOOGLE_WEBHOOK_URL || '';
const WEBHOOK_SUSI = process.env.GOOGLE_WEBHOOK_SUSI || '';
const WEBHOOK_BOKOBZA = process.env.GOOGLE_WEBHOOK_BOKOBZA || '';
const WEBHOOK_FANOUT = process.env.WEBHOOK_FANOUT === '1';

const ALLOWED_ORIGINS = new Set([
  'https://eomil.com',
  'https://www.eomil.com',
  'https://tzach.eomil.com',
  'https://perotli.eomil.com',
  ...String(process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean),
]);

if (!TOKEN_CONFIGURED) {
  console.error('FATAL: WHATSAPP_PROXY_TOKEN is missing or shorter than 32 chars — privileged routes will return 503 until it is set in Fly.io secrets.');
}
if (!WEBHOOK_HMAC_SECRET) {
  console.error('WARNING: WEBHOOK_HMAC_SECRET is not set — webhook payloads are sent unsigned. Set it in Fly.io and verify the signature in Apps Script.');
}
if (!WEBHOOK_URL && !WEBHOOK_SUSI && !WEBHOOK_BOKOBZA) {
  console.error('WARNING: no webhook URL configured (GOOGLE_WEBHOOK_URL / GOOGLE_WEBHOOK_SUSI / GOOGLE_WEBHOOK_BOKOBZA) — incoming messages will not be forwarded anywhere.');
}

// ── Helpers ─────────────────────────────────────────────────────────────────
function hashId(id) {
  return crypto.createHash('sha256').update(String(id)).digest('hex').slice(0, 12);
}

function isValidWebhookUrl(u) {
  try {
    const url = new URL(u);
    return url.protocol === 'https:' && (
      url.hostname === 'script.google.com' ||
      url.hostname.endsWith('.script.googleusercontent.com')
    );
  } catch { return false; }
}

/** Single destination by default; fan-out only with explicit WEBHOOK_FANOUT=1. */
function webhookTargets() {
  const all = [WEBHOOK_URL, WEBHOOK_SUSI, WEBHOOK_BOKOBZA].filter(Boolean);
  const valid = all.filter(isValidWebhookUrl);
  if (valid.length !== all.length) {
    console.error('WARNING: a configured webhook URL was rejected (must be https://script.google.com/…) — it will not receive messages.');
  }
  if (valid.length === 0) return [];
  if (WEBHOOK_FANOUT) return valid;
  // Default: exactly one destination — the first configured one.
  return [valid[0]];
}

function signPayload(body) {
  if (!WEBHOOK_HMAC_SECRET) return {};
  const sig = crypto.createHmac('sha256', WEBHOOK_HMAC_SECRET).update(body).digest('hex');
  return { 'X-Webhook-Signature': `sha256=${sig}` };
}

async function postWebhook(url, payload) {
  const body = JSON.stringify(payload);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signPayload(body) },
      body,
      signal: controller.signal,
    });
    if (!res.ok) console.error(`Webhook error: ${res.status} for target hash ${hashId(url)}`);
    return res.ok;
  } catch (err) {
    console.error(`Webhook error: ${err.message} for target hash ${hashId(url)}`);
    return false;
  } finally {
    clearTimeout(timer);
  }
}

// ── CORS (allowlist only) ───────────────────────────────────────────────────
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Vary', 'Origin');
    res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type, X-Auth-Token, Authorization');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ── Auth (fail closed, timing-safe) ─────────────────────────────────────────
function tokenMatches(provided) {
  if (!provided || typeof provided !== 'string') return false;
  // Compare SHA-256 digests so the check is constant-time and length-safe.
  const a = crypto.createHash('sha256').update(TOKEN).digest();
  const b = crypto.createHash('sha256').update(provided).digest();
  return crypto.timingSafeEqual(a, b);
}

function requireAuth(req, res, next) {
  if (!TOKEN_CONFIGURED) return res.status(503).json({ error: 'auth_not_configured' });
  const header = req.headers.authorization || '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
  const provided = bearer || req.headers['x-auth-token'] || '';
  if (!tokenMatches(String(provided))) return res.status(401).json({ error: 'unauthorized' });
  return next();
}

// ── Rate limits ─────────────────────────────────────────────────────────────
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { error: 'too_many_requests' },
});
const sendLimiter = rateLimit({
  windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { error: 'too_many_requests' },
});

// ── WhatsApp state ──────────────────────────────────────────────────────────
let sock = null;
let qrCodeData = null;
let qrServed = false; // one-time per QR
let isConnected = false;

// LID -> phone mapping (in memory only; NEVER exposed via an endpoint)
const lidToPhone = {};

function buildPayload(msg, text, resolvedPhone) {
  const rawJid = msg.key.remoteJid || '';
  const chatId = rawJid;
  const isLid = rawJid.endsWith('@lid') || (rawJid.includes(':') && !rawJid.endsWith('@g.us'));
  const pushName = msg.pushName || '';

  let sender;
  if (isLid) {
    sender = 'LID_' + rawJid.split('@')[0];
  } else {
    const digits = (resolvedPhone || rawJid.split('@')[0]).replace(/\D/g, '');
    sender = digits.startsWith('972') ? digits : '972' + digits.replace(/^0/, '');
  }
  return { sender, rawJid, chatId, text, pushName };
}

async function resolvePhone(msg) {
  const remoteJid = msg.key.remoteJid || '';
  if (remoteJid.endsWith('@g.us')) return null;
  if (remoteJid.endsWith('@s.whatsapp.net') && !remoteJid.includes(':')) {
    return remoteJid.split('@')[0];
  }
  const lid = remoteJid.split('@')[0];
  if (lidToPhone[lid]) return lidToPhone[lid];
  if (msg.message?.senderPn) {
    const pn = msg.message.senderPn.split('@')[0];
    lidToPhone[lid] = pn;
    console.log(`LID resolved: ${hashId(lid)}`);
    return pn;
  }
  return null;
}

async function connectToWhatsApp() {
  const { state, saveCreds } = await useMultiFileAuthState('./auth');

  sock = makeWASocket({
    auth: state,
    logger: pino({ level: 'silent' }),
    browser: ['WhatsApp', 'Chrome', '120.0.0'],
    connectTimeoutMs: 60000,
    defaultQueryTimeoutMs: 60000,
  });

  sock.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect, qr } = update;

    if (qr) {
      console.log('QR received');
      qrCodeData = await qrcode.toDataURL(qr);
      qrServed = false; // a fresh QR may be served once
      isConnected = false;
    }

    if (connection === 'close') {
      isConnected = false;
      qrCodeData = null;
      qrServed = false;
      const code = lastDisconnect?.error?.output?.statusCode;
      console.log('Connection closed, code:', code);
      if (code !== DisconnectReason.loggedOut) {
        setTimeout(connectToWhatsApp, 5000);
      }
    }

    if (connection === 'open') {
      isConnected = true;
      qrCodeData = null;
      qrServed = false;
      console.log('WhatsApp connected');
    }
  });

  sock.ev.on('creds.update', saveCreds);

  sock.ev.on('messages.upsert', async ({ messages, type }) => {
    if (type !== 'notify') return;

    for (const msg of messages) {
      if (msg.key.fromMe) continue;

      const text =
        msg.message?.conversation ||
        msg.message?.extendedTextMessage?.text ||
        msg.message?.buttonsResponseMessage?.selectedDisplayText ||
        msg.message?.listResponseMessage?.title ||
        '';

      if (!text.trim()) continue;
      if ((msg.key.remoteJid || '').endsWith('@g.us')) continue;

      const resolvedPhone = await resolvePhone(msg);
      const payload = buildPayload(msg, text, resolvedPhone);
      console.log(`IN | chat=${hashId(payload.chatId)} | text_len=${text.length}`);

      const targets = webhookTargets();
      if (targets.length === 0) continue;
      await Promise.all(targets.map((url) => postWebhook(url, payload)));
    }
  });
}

// ── Routes ──────────────────────────────────────────────────────────────────
app.get('/', (req, res) => res.send('OK'));

// Public, minimal: no QR flag, no LID counts.
app.get('/health', (req, res) => {
  res.json({ status: 'ok', connected: isConnected });
});

app.get('/status', authLimiter, requireAuth, (req, res) => {
  res.json({ connected: isConnected });
});

// QR: auth-only, one-time per QR, no-store. Disabled entirely with QR_ENABLED=0.
app.get('/qr', authLimiter, requireAuth, (req, res) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
  if (!QR_ENABLED) return res.status(404).json({ error: 'not_found' });
  if (isConnected) return res.send('<h1 style="color:green">מחובר לווטסאפ</h1>');
  if (!qrCodeData) return res.send('<h1>ממתין ל-QR... רענן בעוד 10 שניות</h1><meta http-equiv="refresh" content="10">');
  if (qrServed) return res.status(410).json({ error: 'qr_already_served' });
  qrServed = true; // one-time: the image is served exactly once per QR
  res.send(`
    <html><body style="text-align:center;font-family:Arial">
    <h2>סרוק עם ווטסאפ:</h2>
    <img src="${qrCodeData}" style="width:300px;height:300px"/>
    <p>הקוד תקף ל-60 שניות, ומוצג פעם אחת בלבד</p>
    </body></html>
  `);
});

// NOTE: GET /lids was REMOVED — it exposed the LID -> phone mapping (PII).

const CHAT_ID_RE = /^[0-9]{5,20}@(s\.whatsapp\.net|lid|g\.us)$/;

app.post('/send', authLimiter, sendLimiter, requireAuth, async (req, res) => {
  const { chatId, message } = req.body || {};
  if (!isConnected || !sock) return res.status(503).json({ error: 'not_connected' });
  if (!chatId || !message) return res.status(400).json({ error: 'missing_chatId_or_message' });
  if (typeof chatId !== 'string' || !CHAT_ID_RE.test(chatId)) {
    return res.status(400).json({ error: 'invalid_chatId' });
  }
  if (typeof message !== 'string' || message.length === 0 || message.length > 4096) {
    return res.status(400).json({ error: 'invalid_message' });
  }
  try {
    await sock.sendMessage(chatId, { text: message });
    console.log(`Sent | chat=${hashId(chatId)} | msg_len=${message.length}`);
    res.json({ ok: true });
  } catch (e) {
    console.error(`Send error | chat=${hashId(chatId)}: ${e.message}`);
    res.status(500).json({ error: 'send_failed' });
  }
});

// ── Start ───────────────────────────────────────────────────────────────────
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
  connectToWhatsApp();
});
