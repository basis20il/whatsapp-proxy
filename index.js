const fetch = require('node-fetch');
const { default: makeWASocket, useMultiFileAuthState, DisconnectReason } = require('@whiskeysockets/baileys');
const express = require('express');
const qrcode = require('qrcode');
const pino = require('pino');

const app = express();
app.use(express.json());

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

let sock = null;
let qrCodeData = null;
let isConnected = false;

// מיפוי LID → מספר טלפון (נשמר בזיכרון)
const lidToPhone = {};

const GOOGLE_WEBHOOK_SUSI    = 'https://script.google.com/macros/s/AKfycbyU4OPQ8tCZ-Zix4UvWCyfL1FSh71rHiPXv8p7T4YLbPyBBAyxjEGFV8fqEEVx1pVCk/exec';
const GOOGLE_WEBHOOK_BOKOBZA = 'https://script.google.com/macros/s/AKfycbyviixBmpNKCSNVDTX5MWLd1PnMai7M7R-RTFX5AV3hNUF8A93Z3ZlMlGfOq3hassUxSw/exec';

/**
 * buildPayload — בונה את הפורמט שמצפה לו doPost ב-Apps Script (גרסה 28+)
 *
 * שדות שנשלחים:
 *   sender   — מספר מנורמל (972...) או LID_XXXXXXX אם LID
 *   rawJid   — המזהה המקורי מ-WhatsApp (xxx@s.whatsapp.net / xxx@lid)
 *   chatId   — לאן לענות (תמיד remoteJid)
 *   text     — תוכן ההודעה
 *   pushName — שם המשתמש (אם זמין)
 */
function buildPayload(msg, text, resolvedPhone) {
  const rawJid  = msg.key.remoteJid || '';
  const chatId  = rawJid;                         // תמיד נשלח לשם חזרה
  const isLid   = rawJid.endsWith('@lid') || (rawJid.includes(':') && !rawJid.endsWith('@g.us'));
  const pushName = msg.pushName || '';

  let sender;
  if (isLid) {
    // LID — שולחים עם prefix מיוחד כדי ש-Apps Script יזהה
    const lidRaw = rawJid.split('@')[0];
    sender = 'LID_' + lidRaw;
  } else {
    // מספר רגיל — נרמל ל-972...
    const digits = (resolvedPhone || rawJid.split('@')[0]).replace(/\D/g, '');
    sender = digits.startsWith('972') ? digits : '972' + digits.replace(/^0/, '');
  }

  return { sender, rawJid, chatId, text, pushName };
}

/**
 * resolvePhone — מנסה לחלץ מספר טלפון אמיתי מה-LID
 * מנגנון: senderPn (Baileys מספק לפעמים), ואחרת fallback ל-LID כ-sender
 */
async function resolvePhone(msg) {
  const remoteJid = msg.key.remoteJid || '';

  // קבוצה — לא רלוונטי
  if (remoteJid.endsWith('@g.us')) return null;

  // מספר רגיל
  if (remoteJid.endsWith('@s.whatsapp.net') && !remoteJid.includes(':')) {
    return remoteJid.split('@')[0];
  }

  // LID — נסה לפתור
  const lid = remoteJid.split('@')[0];

  // אם כבר פתרנו בעבר
  if (lidToPhone[lid]) return lidToPhone[lid];

  // Baileys לפעמים מכיל senderPn בתוך ה-message
  if (msg.message?.senderPn) {
    const pn = msg.message.senderPn.split('@')[0];
    lidToPhone[lid] = pn;
    console.log(`🔗 LID resolved: ${lid} → ${pn}`);
    return pn;
  }

  // לא הצלחנו — נחזיר null (buildPayload יסמן כ-LID_)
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
      console.log('QR received, generating image...');
      qrCodeData = await qrcode.toDataURL(qr);
      isConnected = false;
    }

    if (connection === 'close') {
      isConnected = false;
      qrCodeData = null;
      const code = lastDisconnect?.error?.output?.statusCode;
      console.log('Connection closed, code:', code);
      if (code !== DisconnectReason.loggedOut) {
        setTimeout(connectToWhatsApp, 5000);
      }
    }

    if (connection === 'open') {
      isConnected = true;
      qrCodeData = null;
      console.log('✅ WhatsApp connected!');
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

      // לא קבוצות
      if ((msg.key.remoteJid || '').endsWith('@g.us')) continue;

      const resolvedPhone = await resolvePhone(msg);
      const payload       = buildPayload(msg, text, resolvedPhone);

      console.log(`📩 IN | chatId=${payload.chatId} | sender=${payload.sender} | text="${text.substring(0, 60)}"`);

      try {
        await Promise.all([
          fetch(GOOGLE_WEBHOOK_SUSI, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          }),
          fetch(GOOGLE_WEBHOOK_BOKOBZA, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          })
        ]);
        console.log(`✅ Webhooks sent for chatId=${payload.chatId}`);
      } catch (err) {
        console.error(`❌ Webhook error: ${err.message}`);
      }
    }
  });
}

// ── Routes ────────────────────────────────────────────────────────────────────

app.get('/', (req, res) => res.send('OK'));

app.get('/health', (req, res) => {
  res.json({
    status: isConnected ? 'connected' : 'disconnected',
    connected: isConnected,
    hasQR: !!qrCodeData,
    mapped_lids: Object.keys(lidToPhone).length
  });
});

app.get('/qr', (req, res) => {
  if (isConnected) return res.send('<h1 style="color:green">✅ מחובר לווטסאפ!</h1>');
  if (!qrCodeData)  return res.send('<h1>⏳ ממתין ל-QR... רענן בעוד 10 שניות</h1><meta http-equiv="refresh" content="10">');
  res.send(`
    <html><body style="text-align:center;font-family:Arial">
    <h2>סרוק עם ווטסאפ:</h2>
    <img src="${qrCodeData}" style="width:300px;height:300px"/>
    <p>הקוד תקף ל-60 שניות</p>
    <meta http-equiv="refresh" content="55">
    </body></html>
  `);
});

app.get('/status', (req, res) => {
  res.json({
    connected: isConnected,
    hasQR: !!qrCodeData,
    mapped_lids: Object.keys(lidToPhone).length
  });
});

app.get('/lids', (req, res) => {
  res.json({ mapped: lidToPhone });
});

app.post('/send', async (req, res) => {
  const { chatId, message } = req.body;
  if (!isConnected || !sock) return res.status(503).json({ error: 'לא מחובר' });
  if (!chatId || !message)   return res.status(400).json({ error: 'חסר chatId או message' });
  try {
    await sock.sendMessage(chatId, { text: message });
    console.log(`📤 Sent to ${chatId}: "${message.substring(0, 60)}"`);
    res.json({ ok: true });
  } catch (e) {
    console.error(`❌ Send error to ${chatId}: ${e.message}`);
    res.status(500).json({ error: e.message });
  }
});

// ── Start ─────────────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Server running on port ${PORT}`);
  connectToWhatsApp();
});