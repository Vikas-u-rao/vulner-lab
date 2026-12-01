const express = require('express');
const path = require('path');
const cookieParser = require('cookie-parser');
const db = require('./db');

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// VULNERABLE: store `user` and `role` in plain, client-editable cookies (bug #7)
// No httpOnly / sameSite flags, no server-side session store.
app.use((req, res, next) => {
  req.user = req.cookies.user;
  req.role = req.cookies.role;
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

// POST /register - BUG #6: weak password storage (plaintext)
app.post('/register', (req, res) => {
  const { username, password } = req.body;
  try {
    // VULNERABLE: plaintext password stored (no bcrypt)
    db.prepare(
      'INSERT INTO users (username, password, role, bio) VALUES (?, ?, ?, ?)'
    ).run(username, password, 'user', '');
    res.redirect('/login');
  } catch (e) {
    res.render('register', { error: 'Username already exists' });
  }
});

// GET /login
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

// POST /login - BUG #1: SQL injection via string concatenation
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  // VULNERABLE: SQLi - query built by string concatenation
  const row = db.prepare(
    `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`
  ).get();
  if (row) {
    res.cookie('user', row.username);
    res.cookie('role', row.role);
    res.redirect('/notes');
  } else {
    res.render('login', { error: 'Invalid credentials' });
  }
});

// GET /logout
app.get('/logout', (req, res) => {
  res.clearCookie('user');
  res.clearCookie('role');
  res.redirect('/login');
});

// GET /notes - list the logged-in user's notes
app.get('/notes', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const notes = db.prepare(
    'SELECT * FROM notes WHERE user_id = (SELECT id FROM users WHERE username = ?)'
  ).all(req.user);
  res.render('notes', { user: req.user, notes });
});

// POST /notes - create a note (bug #4: stored XSS via note body)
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

// GET /notes/:id - BUG #5: IDOR (no ownership check)
app.get('/notes/:id', (req, res) => {
  if (!req.user) return res.redirect('/login');
  // VULNERABLE: IDOR - no ownership check, any user can view any note
  const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
  if (!note) return res.status(404).send('Note not found');
  const owner = db.prepare('SELECT username FROM users WHERE id = ?').get(note.user_id);
  res.render('note', { note, owner });
});

// GET /search - BUG #2: SQL injection + BUG #3: reflected XSS
app.get('/search', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const q = req.query.q || '';
  // VULNERABLE: SQLi - LIKE '%${q}%' concatenated into SQL
  const notes = db.prepare(
    `SELECT * FROM notes WHERE user_id = (SELECT id FROM users WHERE username = ?) AND title LIKE '%${q}%'`
  ).all(req.user);
  // VULNERABLE: reflected XSS - query echoed unescaped (<%- q %>)
  res.render('search', { user: req.user, q, notes });
});

// GET /profile
app.get('/profile', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(req.user);
  res.render('profile', { user });
});

// POST /profile - BUG #4: stored XSS via bio (optional: missing CSRF token)
app.post('/profile', (req, res) => {
  if (!req.user) return res.redirect('/login');
  const { bio } = req.body;
  // VULNERABLE: bio stored as-is and rendered unescaped (stored XSS)
  db.prepare('UPDATE users SET bio = ? WHERE username = ?').run(bio, req.user);
  res.redirect('/profile');
});

// GET /admin - BUG #7: broken access control (role read from client-editable cookie)
app.get('/admin', (req, res) => {
  // VULNERABLE: role read from client-editable cookie (`role=user` can be changed to `role=admin`)
  if (req.role !== 'admin') return res.status(403).send('Access denied');
  const users = db.prepare('SELECT id, username, role FROM users').all();
  res.render('admin', { users });
});

app.listen(3000, '127.0.0.1', () => {
  console.log('Vulnerable app running on http://127.0.0.1:3000');
});

module.exports = app;
