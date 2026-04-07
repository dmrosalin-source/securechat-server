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
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_THIS_IN_PRODUCTION_USE_A_LONG_RANDOM_STRING';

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
app.use(cors());
app.use(express.json({ limit: '64kb' }));

const limiter = rateLimit({ windowMs: 60_000, max: 100 });
app.use(limiter);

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
  return jwt.sign({ userId, username }, JWT_SECRET, { expiresIn: '30d' });
}

// ─── Auth routes ─────────────────────────────────────────────────────────────

app.post('/auth/register', (req, res) => {
  const { username, publicKey } = req.body;
  if (!username || !publicKey) return res.status(400).json({ error: 'Missing fields' });
  if (!/^[a-zA-Z0-9_]{3,32}$/.test(username)) {
    return res.status(400).json({ error: 'Username: 3-32 chars, letters/numbers/underscore only' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (existing) return res.status(409).json({ error: 'Username taken' });

  const userId = uuidv4();
  db.prepare('INSERT INTO users (id, username, public_key, created_at) VALUES (?, ?, ?, ?)')
    .run(userId, username, publicKey, Date.now());

  res.json({ userId, token: makeToken(userId, username) });
});

app.post('/auth/login', (req, res) => {
  const { username, publicKey } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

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
  cors: { origin: '*' },
  pingTimeout: 60000,
});

// Map userId -> socket.id for online routing
const onlineUsers = new Map();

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
    const { toUserId, ciphertext, nonce, ephemeralPublicKey, localId } = data;
    if (!toUserId || !ciphertext || !nonce || !ephemeralPublicKey) return;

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
    console.log(`[-] ${socket.userId} disconnected`);
  });
});

// ─── Start ───────────────────────────────────────────────────────────────────

server.listen(PORT, () => {
  console.log(`SecureChat server running on port ${PORT}`);
  console.log(`Relay-only: server cannot read any messages.`);
});
