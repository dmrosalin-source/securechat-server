/**
 * SecureChat Backend Server
 *
 * This server is a RELAY ONLY — it never sees plaintext messages.
 * It stores:
 *   - Usernames and public keys (for key distribution)
 *   - Encrypted ciphertext (which it cannot read)
 *
 * Architecture:
 *   - Express for REST (auth, user lookup)
 *   - Socket.IO for real-time message relay
 *   - SQLite for persistence (swap for PostgreSQL in production)
 *   - JWT for session tokens
 */

require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Database = require('better-sqlite3');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const PORT = process.env.PORT || 3001;

// JWT_SECRET MUST be set via environment variable — no insecure fallback
if (!process.env.JWT_SECRET) {
  console.error('FATAL: JWT_SECRET environment variable is not set. Exiting.');
  process.exit(1);
}
const JWT_SECRET = process.env.JWT_SECRET;

// Allowed origins for CORS — restrict to your app's domains
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').filter(Boolean);

// ─── Database setup ─────────────────────────────────────────────────────────

const db = new Database(process.env.DB_PATH || './securechat.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    from_user_id TEXT NOT NULL,
    to_user_id TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    nonce TEXT NOT NULL,
    ephemeral_public_key TEXT NOT NULL,
    delivered INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (from_user_id) REFERENCES users(id),
    FOREIGN KEY (to_user_id) REFERENCES users(id)
  );

  CREATE INDEX IF NOT EXISTS idx_messages_to_user ON messages(to_user_id, delivered);
`);

// ─── Express setup ───────────────────────────────────────────────────────────

const app = express();
const server = http.createServer(app);

app.use(helmet());
app.use(cors({
  origin: ALLOWED_ORIGINS.length > 0
    ? (origin, cb) => {
        // Allow requests with no origin (mobile apps, curl) or matching origins
        if (!origin || ALLOWED_ORIGINS.includes(origin)) cb(null, true);
        else cb(new Error('CORS blocked'));
      }
    : undefined, // allow all only if ALLOWED_ORIGINS not configured (dev mode)
}));
app.use(express.json({ limit: '64kb' }));

// Stricter rate limiting per endpoint
const authLimiter = rateLimit({ windowMs: 15 * 60_000, max: 20, message: { error: 'Too many attempts, try again later' } });
const generalLimiter = rateLimit({ windowMs: 60_000, max: 100 });
app.use(generalLimiter);

// ─── Auth middleware ─────────────────────────────────────────────────────────

function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function makeToken(userId, username) {
  return jwt.sign({ userId, username }, JWT_SECRET, { expiresIn: '7d' });
}

/**
 * Validate that a public key is valid base64-encoded 32-byte X25519 key.
 */
function isValidPublicKey(publicKey) {
  if (typeof publicKey !== 'string') return false;
  try {
    const decoded = Buffer.from(publicKey, 'base64');
    return decoded.length === 32 && Buffer.from(decoded).toString('base64') === publicKey;
  } catch {
    return false;
  }
}

// ─── Auth routes ─────────────────────────────────────────────────────────────

app.post('/auth/register', authLimiter, (req, res) => {
  const { username, publicKey } = req.body;
  if (!username || !publicKey) return res.status(400).json({ error: 'Missing fields' });
  if (!/^[a-zA-Z0-9_]{3,32}$/.test(username)) {
    return res.status(400).json({ error: 'Username: 3-32 chars, letters/numbers/underscore only' });
  }
  if (!isValidPublicKey(publicKey)) {
    return res.status(400).json({ error: 'Invalid public key: must be base64-encoded 32-byte X25519 key' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (existing) return res.status(409).json({ error: 'Username taken' });

  const userId = uuidv4();
  db.prepare('INSERT INTO users (id, username, public_key, created_at) VALUES (?, ?, ?, ?)')
    .run(userId, username, publicKey, Date.now());

  res.json({ userId, token: makeToken(userId, username) });
});

app.post('/auth/login', authLimiter, (req, res) => {
  const { username, publicKey } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  if (!isValidPublicKey(publicKey)) {
    return res.status(400).json({ error: 'Invalid public key' });
  }

  // Update public key in case user reinstalled the app
  db.prepare('UPDATE users SET public_key = ? WHERE id = ?').run(publicKey, user.id);

  res.json({ userId: user.id, token: makeToken(user.id, username) });
});

// ─── User routes ─────────────────────────────────────────────────────────────

app.get('/users/find', requireAuth, (req, res) => {
  const { username } = req.query;
  if (!username) return res.status(400).json({ error: 'Missing username' });

  const user = db.prepare('SELECT id, username, public_key FROM users WHERE username = ?').get(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  res.json({ userId: user.id, username: user.username, publicKey: user.public_key });
});

// ─── Socket.IO ───────────────────────────────────────────────────────────────

const io = new Server(server, {
  cors: ALLOWED_ORIGINS.length > 0
    ? { origin: ALLOWED_ORIGINS }
    : { origin: true }, // permissive only when ALLOWED_ORIGINS not configured (dev)
  pingTimeout: 60000,
  maxHttpBufferSize: 64 * 1024, // 64KB max message size
});

// Map userId -> socket.id for online routing
const onlineUsers = new Map();

// Per-socket message rate limiter: max 30 messages per 10 seconds
const socketRateLimits = new Map();
function checkSocketRate(socketId) {
  const now = Date.now();
  const window = 10_000; // 10 seconds
  const maxMessages = 30;
  let record = socketRateLimits.get(socketId);
  if (!record) {
    record = { timestamps: [] };
    socketRateLimits.set(socketId, record);
  }
  record.timestamps = record.timestamps.filter(t => now - t < window);
  if (record.timestamps.length >= maxMessages) return false;
  record.timestamps.push(now);
  return true;
}

io.use((socket, next) => {
  const { userId, token } = socket.handshake.auth;
  if (!userId || !token) return next(new Error('Authentication required'));
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.userId !== userId) return next(new Error('Token mismatch'));
    socket.userId = userId;
    next();
  } catch {
    next(new Error('Invalid token'));
  }
});

io.on('connection', (socket) => {
  onlineUsers.set(socket.userId, socket.id);
  console.log(`[+] ${socket.userId} connected`);

  // Deliver any queued messages
  const pending = db.prepare(
    'SELECT * FROM messages WHERE to_user_id = ? AND delivered = 0 ORDER BY created_at ASC'
  ).all(socket.userId);

  for (const msg of pending) {
    socket.emit('message_received', {
      id: msg.id,
      fromUserId: msg.from_user_id,
      toUserId: msg.to_user_id,
      ciphertext: msg.ciphertext,
      nonce: msg.nonce,
      ephemeralPublicKey: msg.ephemeral_public_key,
      timestamp: msg.created_at,
    });
    db.prepare('UPDATE messages SET delivered = 1 WHERE id = ?').run(msg.id);
  }

  socket.on('send_message', (data) => {
    // Rate limit: prevent message flooding
    if (!checkSocketRate(socket.id)) {
      socket.emit('error_message', { error: 'Rate limit exceeded \u2014 slow down' });
      return;
    }

    const { toUserId, ciphertext, nonce, ephemeralPublicKey, localId } = data;
    if (!toUserId || !ciphertext || !nonce || !ephemeralPublicKey) return;

    // Validate payload sizes (prevent oversized messages)
    if (typeof ciphertext !== 'string' || ciphertext.length > 50000) return;
    if (typeof nonce !== 'string' || nonce.length > 64) return;
    if (typeof ephemeralPublicKey !== 'string' || ephemeralPublicKey.length > 64) return;
    if (typeof toUserId !== 'string' || toUserId.length > 64) return;

    // Verify recipient exists
    const recipient = db.prepare('SELECT id FROM users WHERE id = ?').get(toUserId);
    if (!recipient) return;

    const msgId = uuidv4();
    const now = Date.now();

    db.prepare(
      'INSERT INTO messages (id, from_user_id, to_user_id, ciphertext, nonce, ephemeral_public_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(msgId, socket.userId, toUserId, ciphertext, nonce, ephemeralPublicKey, now);

    // Confirm delivery to sender
    socket.emit('message_delivered', { localId, serverId: msgId });

    // Relay to recipient if online
    const recipientSocketId = onlineUsers.get(toUserId);
    if (recipientSocketId) {
      const fromUser = db.prepare('SELECT username FROM users WHERE id = ?').get(socket.userId);
      io.to(recipientSocketId).emit('message_received', {
        id: msgId,
        fromUserId: socket.userId,
        fromUsername: fromUser?.username || 'Unknown',
        toUserId,
        ciphertext,
        nonce,
        ephemeralPublicKey,
        timestamp: now,
      });
      db.prepare('UPDATE messages SET delivered = 1 WHERE id = ?').run(msgId);
    }
    // Otherwise message stays in DB until recipient connects
  });

  socket.on('disconnect', () => {
    onlineUsers.delete(socket.userId);
    socketRateLimits.delete(socket.id);
    console.log(`[-] ${socket.userId} disconnected`);
  });
});

// ─── Start ───────────────────────────────────────────────────────────────────

server.listen(PORT, () => {
  console.log(`SecureChat server running on port ${PORT}`);
  console.log(`Relay-only: server cannot read any messages.`);
});
