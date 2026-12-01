const express = require('express');
const path = require('path');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const db = require('./db');

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// FIXED: security headers including Content-Security-Policy (bugs #3 & #4)
app.use(
  helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
    },
  })
);

// FIXED: server-side sessions stored in a Map; only a random session ID
// is sent to the browser in an httpOnly, sameSite=strict cookie (bug #7)
const sessions = new Map();
function createSession(username, role) {
  const sid = crypto.randomBytes(16).toString('hex');
  sessions.set(sid, { username, role });
  return sid;
}
function getSession(sid) {
  return sid ? sessions.get(sid) : undefined;
}
function destroySession(sid) {
  if (sid) sessions.delete(sid);
}

app.use((req, res, next) => {
  const sid = req.cookies.session_id;
  const session = getSession(sid);
  req.session = session;
  req.user = session ? session.username : undefined;
  req.role = session ? session.role : undefined;
  next();
});

// GET / - redirect to login
app.get('/', (req, res) => {
  res.redirect('/login');
});

// GET /register
app.get('/register', (req, res) => {
  res.render('register', { error: null });
});

// POST /register - FIXED: bcrypt hash (bug #6 fixed)
app.post('/register', (req, res) => {
  const { username, password } = req.body;
  try {
    const hash = bcrypt.hashSync(password, 10);
    db.prepare(
      'INSERT INTO users (username, password, role, bio) VALUES (?, ?, ?, ?)'
    ).run(username, hash, 'user', '');
    res.redirect('/login');
  } catch (e) {
    res.render('register', { error: 'Username already exists' });
  }
});

// GET /login
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

// POST /login - FIXED: parameterized query (bug #1 fixed)
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  // FIXED: parameterized query, no string concatenation
  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (row && bcrypt.compareSync(password, row.password)) {
    const sid = createSession(row.username, row.role);
    // FIXED: httpOnly + sameSite=strict session cookie, no role in cookie
    res.cookie('session_id', sid, { httpOnly: true, sameSite: 'strict' });
    res.redirect('/notes');
  } else {
    res.render('login', { error: 'Invalid credentials' });
  }
});

// GET /logout
app.get('/logout', (req, res) => {
  const sid = req.cookies.session_id;
  destroySession(sid);
  res.clearCookie('session_id');
  res.redirect('/login');
});

// GET /notes
app.get('/notes', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const notes = db.prepare(
    'SELECT * FROM notes WHERE user_id = (SELECT id FROM users WHERE username = ?)'
  ).all(req.user);
  res.render('notes', { user: req.user, notes });
});

// POST /notes
app.post('/notes', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const { title, body } = req.body;
  const userId = db.prepare('SELECT id FROM users WHERE username = ?').get(req.user).id;
  db.prepare('INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)').run(
    userId,
    title,
    body
  );
  res.redirect('/notes');
});

// GET /notes/:id - FIXED: ownership check (bug #5 fixed)
app.get('/notes/:id', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
  if (!note) return res.status(404).send('Note not found');
  // FIXED: ensure the note belongs to the logged-in user
  const userId = db.prepare('SELECT id FROM users WHERE username = ?').get(req.user).id;
  if (note.user_id !== userId) return res.status(403).send('Access denied');
  const owner = db.prepare('SELECT username FROM users WHERE id = ?').get(note.user_id);
  res.render('note', { note, owner });
});

// GET /search - FIXED: parameterized LIKE (bug #2 fixed)
// Reflected XSS fixed by escaping output in the view (bug #3 fixed)
app.get('/search', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const q = req.query.q || '';
  // FIXED: parameterized query; pattern built in JS, passed as a parameter
  const notes = db.prepare(
    `SELECT * FROM notes WHERE user_id = (SELECT id FROM users WHERE username = ?) AND title LIKE ?`
  ).all(req.user, `%${q}%`);
  res.render('search', { user: req.user, q, notes });
});

// GET /profile
app.get('/profile', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(req.user);
  res.render('profile', { user });
});

// POST /profile - Stored XSS fixed by escaping output in the view (bug #4 fixed)
app.post('/profile', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const { bio } = req.body;
  db.prepare('UPDATE users SET bio = ? WHERE username = ?').run(bio, req.user);
  res.redirect('/profile');
});

// GET /admin - FIXED: role read from server-side session (bug #7 fixed)
app.get('/admin', (req, res) => {
  // FIXED: role comes from server-side session, not a client-editable cookie
  if (req.role !== 'admin') return res.status(403).send('Access denied');
  const users = db.prepare('SELECT id, username, role FROM users').all();
  res.render('admin', { users });
});

app.listen(3001, '127.0.0.1', () => {
  console.log('Secure app running on http://127.0.0.1:3001');
});

module.exports = app;
