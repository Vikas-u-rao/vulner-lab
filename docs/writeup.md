# Vulnerability Write-up — Vulnerable-App Lab

One section per bug. Each maps to an OWASP Top 10 (2021) category.

---

## Bug #1 — SQL Injection on `POST /login`

**OWASP Top 10:** A03:2021 – Injection

**What it is:** The login query is built by concatenating raw user input directly into the SQL string, allowing an attacker to alter the query's logic.

**Vulnerable code snippet** (`vulnerable/app.js`):
```js
// VULNERABLE: SQLi - query built by string concatenation
const row = db.prepare(
  `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`
).get();
```

**Impact:** Authentication bypass. Logging in as `admin' --` comments out the password check and logs the attacker in as admin without a valid password.

**Fixed code snippet** (`secure/app.js`):
```js
// FIXED: parameterized query, no string concatenation
const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
if (row && bcrypt.compareSync(password, row.password)) { ... }
```

**Why the fix works:** Parameterized queries send the user input as a bound value, not as part of the SQL command, so it can never change the query structure. Combined with bcrypt, only a correct password for a real user succeeds.

---

## Bug #2 — SQL Injection on `GET /search`

**OWASP Top 10:** A03:2021 – Injection

**What it is:** The search `LIKE` pattern is built by concatenating the `q` parameter into the SQL string.

**Vulnerable code snippet** (`vulnerable/app.js`):
```js
// VULNERABLE: SQLi - LIKE '%${q}%' concatenated into SQL
const notes = db.prepare(
  `SELECT * FROM notes WHERE ... AND title LIKE '%${q}%'`
).all(req.user);
```

**Impact:** An attacker can use UNION-based injection to read data from other tables (e.g. all usernames and passwords), bypassing the intended per-user filtering.

**Fixed code snippet** (`secure/app.js`):
```js
// FIXED: parameterized query; pattern built in JS, passed as a parameter
const notes = db.prepare(
  `SELECT * FROM notes WHERE user_id = (SELECT id FROM users WHERE username = ?) AND title LIKE ?`
).all(req.user, `%${q}%`);
```

**Why the fix works:** The `?` placeholder treats `%${q}%` as a literal bound value. Even if `q` contains SQL keywords, they are never interpreted as SQL.

---

## Bug #3 — Reflected XSS on `GET /search`

**OWASP Top 10:** A03:2021 – Injection (Cross-Site Scripting)

**What it is:** The `q` parameter is echoed back into the page unescaped using EJS's `<%- %>` tag, so attacker-supplied HTML/JS executes in the victim's browser.

**Vulnerable code snippet** (`vulnerable/views/search.ejs`):
```ejs
<!-- VULNERABLE: reflected XSS - query echoed unescaped -->
<h3>Results for: <%- q %></h3>
```

**Impact:** Arbitrary JavaScript execution in the context of the app (e.g. stealing session cookies, performing actions as the user).

**Fixed code snippet** (`secure/views/search.ejs` + `secure/app.js`):
```ejs
<!-- FIXED: output escaped -->
<h3>Results for: <%= q %></h3>
```
```js
// FIXED: security headers including CSP (helmet)
app.use(helmet.contentSecurityPolicy({ ... }));
```

**Why the fix works:** `<%= %>` HTML-escapes output, so `<script>` becomes `&lt;script&gt;` and cannot execute. The CSP header further blocks inline script execution as defense in depth.

---

## Bug #4 — Stored XSS (Profile bio / Note body)

**OWASP Top 10:** A03:2021 – Injection (Cross-Site Scripting)

**What it is:** User-supplied bio (profile) and note body are stored in the database and later rendered unescaped (`<%- %>`), so the payload is served to every viewer of that profile/note.

**Vulnerable code snippet** (`vulnerable/views/profile.ejs`):
```ejs
<!-- VULNERABLE: stored XSS - bio rendered unescaped -->
<p><strong>Bio:</strong><br><%- user.bio %></p>
```

**Impact:** Persistent JavaScript execution for anyone viewing the affected profile or note (e.g. cookie theft, defacement, phishing).

**Fixed code snippet** (`secure/views/profile.ejs`, `secure/views/note.ejs` + `secure/app.js`):
```ejs
<!-- FIXED: output escaped -->
<p><strong>Bio:</strong><br><%= user.bio %></p>
```
```js
// FIXED: CSP header via helmet (defense in depth)
app.use(helmet.contentSecurityPolicy({ ... }));
```

**Why the fix works:** Escaping neutralizes HTML/JS in stored content. CSP provides an additional layer that blocks execution of any inline scripts that might slip through.

---

## Bug #5 — IDOR on `GET /notes/:id`

**OWASP Top 10:** A01:2021 – Broken Access Control

**What it is:** The note detail route fetches a note by id without checking whether the note belongs to the logged-in user.

**Vulnerable code snippet** (`vulnerable/app.js`):
```js
// VULNERABLE: IDOR - no ownership check
const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
```

**Impact:** Any authenticated user can view any other user's notes by guessing or enumerating note ids.

**Fixed code snippet** (`secure/app.js`):
```js
// FIXED: ensure the note belongs to the logged-in user
const userId = db.prepare('SELECT id FROM users WHERE username = ?').get(req.user).id;
if (note.user_id !== userId) return res.status(403).send('Access denied');
```

**Why the fix works:** The server verifies ownership before returning the note, so a user can only access their own notes.

---

## Bug #6 — Weak password storage (plaintext passwords)

**OWASP Top 10:** A02:2021 – Cryptographic Failures (formerly Sensitive Data Exposure)

**What it is:** Passwords are stored and compared in plain text instead of being hashed.

**Vulnerable code snippet** (`vulnerable/app.js`):
```js
// VULNERABLE: plaintext password stored (no bcrypt)
db.prepare('INSERT INTO users (username, password, role, bio) VALUES (?, ?, ?, ?)')
  .run(username, password, 'user', '');
```

**Impact:** If the database is leaked or read via SQL injection, every user password is exposed in plain text, allowing immediate account takeover.

**Fixed code snippet** (`secure/app.js`, `secure/db.js`):
```js
// FIXED: bcrypt hash on register, compare on login
const hash = bcrypt.hashSync(password, 10);
db.prepare('INSERT INTO users (...) VALUES (?, ?, ?, ?)').run(username, hash, 'user', '');
// login:
if (row && bcrypt.compareSync(password, row.password)) { ... }
```

**Why the fix works:** bcrypt produces a salted, slow hash. Even if the database is exposed, plaintext passwords are not recoverable, and login only succeeds with the correct password.

---

## Bug #7 — Broken access control on `GET /admin`

**OWASP Top 10:** A01:2021 – Broken Access Control

**What it is:** Admin status is determined from a client-editable cookie (`role=user` can be changed to `role=admin`) rather than from server-side data.

**Vulnerable code snippet** (`vulnerable/app.js`):
```js
// VULNERABLE: role read from client-editable cookie
app.use((req, res, next) => {
  req.user = req.cookies.user;
  req.role = req.cookies.role;
  next();
});
...
if (req.role !== 'admin') return res.status(403).send('Access denied');
```

**Impact:** Any user can set `role=admin` in their browser and access `/admin`, which lists all users.

**Fixed code snippet** (`secure/app.js`):
```js
// FIXED: server-side sessions in a Map; only a random session id is sent to the browser
const sessions = new Map();
function createSession(username, role) {
  const sid = crypto.randomBytes(16).toString('hex');
  sessions.set(sid, { username, role });
  return sid;
}
...
res.cookie('session_id', sid, { httpOnly: true, sameSite: 'strict' });
// admin route:
if (req.role !== 'admin') return res.status(403).send('Access denied');
```

**Why the fix works:** Session data (including `role`) lives server-side in the Map. The browser only holds an unguessable, `httpOnly`, `sameSite=strict` session id it cannot forge or tamper with to gain admin privileges.

---

## Optional fixes also applied in `secure/`

- **Security headers:** `helmet` is used (including CSP) to mitigate XSS and other client-side attacks.
- **Cookies:** The secure app uses an `httpOnly`, `sameSite=strict` session cookie instead of plain `user`/`role` cookies.
