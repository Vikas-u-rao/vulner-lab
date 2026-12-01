const Database = require('better-sqlite3');
const path = require('path');
const bcrypt = require('bcrypt');

const db = new Database(path.join(__dirname, 'database.sqlite'));

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT DEFAULT 'user',
    bio TEXT
  );
  CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    title TEXT,
    body TEXT
  );
`);

// Seed fake data only (runs once when the table is empty)
function seed() {
  const count = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
  if (count > 0) return;

  const insertUser = db.prepare(
    'INSERT INTO users (username, password, role, bio) VALUES (?, ?, ?, ?)'
  );
  // FIXED: passwords stored as bcrypt hashes (bug #6 fixed)
  const hash = (pw) => bcrypt.hashSync(pw, 10);
  insertUser.run('admin', hash('adminpass'), 'admin', '');
  insertUser.run('alice', hash('alicepass'), 'user', '');
  insertUser.run('bob', hash('bobpass'), 'user', '');

  const insertNote = db.prepare(
    'INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)'
  );
  const adminId = db.prepare("SELECT id FROM users WHERE username = 'admin'").get().id;
  const aliceId = db.prepare("SELECT id FROM users WHERE username = 'alice'").get().id;
  const bobId = db.prepare("SELECT id FROM users WHERE username = 'bob'").get().id;

  insertNote.run(adminId, 'Admin note 1', 'Secret admin content');
  insertNote.run(adminId, 'Admin note 2', 'More admin secrets');
  insertNote.run(aliceId, 'Alice note 1', 'Alice private note');
  insertNote.run(aliceId, 'Alice note 2', 'Another alice note');
  insertNote.run(bobId, 'Bob note 1', 'Bob private note');
  insertNote.run(bobId, 'Bob note 2', 'Another bob note');
}

seed();

module.exports = db;
