# Vulnerable-App Lab (Mini Project)

A small, **intentionally vulnerable** web app for learning, plus a **patched** version of the same app. For each vulnerability there is a short exploit demo and a short write-up.

**This is an educational lab that runs locally only.**

## ⚠️ Warning

- The `vulnerable/` directory is **intentionally insecure**. It contains SQL injection, XSS, IDOR, plaintext passwords, and broken access control.
- **Run `vulnerable/` locally only.** Never deploy it, never expose it to the internet, and never bind it to anything other than `127.0.0.1`.
- Use `secure/` if you want a reference implementation with the fixes applied.

## Tech stack

- Node.js 18+ with Express
- SQLite via `better-sqlite3`
- EJS templates (server-rendered, no frontend framework)
- `cookie-parser`, `bcrypt` (secure only), `helmet` (secure only), hand-written CSRF-style/session handling

## Folder structure

```
vuln-lab/
├── vulnerable/          # Intentionally vulnerable app (port 3000)
├── secure/              # Patched app (port 3001)
├── exploits/
│   └── exploits.md      # Steps + payloads for each bug
├── docs/
│   └── writeup.md       # Vulnerability, impact, fix, OWASP mapping
└── README.md
```

## Setup and run

### 1. Install dependencies

```bash
# Vulnerable app
cd vulnerable
npm install

# Secure app (in another terminal)
cd ../secure
npm install
```

### 2. Run both apps locally

Terminal 1 — vulnerable app on port 3000:
```bash
cd vulnerable
npm start   # http://127.0.0.1:3000
```

Terminal 2 — secure app on port 3001:
```bash
cd secure
npm start   # http://127.0.0.1:3001
```

Both servers bind to `127.0.0.1` only (see `app.listen(3000, '127.0.0.1')` and `app.listen(3001, '127.0.0.1')`).

## Seed accounts (fake data only)

| Username | Password | Role |
|----------|----------|------|
| admin    | adminpass | admin |
| alice    | alicepass | user |
| bob      | bobpass   | user |

Each user has two notes.

## Routes (same in both versions)

- `GET/POST /register` — create user
- `GET/POST /login` — log in, set session cookie
- `GET /logout` — log out
- `GET /notes` — list the logged-in user's notes
- `POST /notes` — create a note
- `GET /notes/:id` — view one note
- `GET /search?q=` — search the user's notes by title
- `GET/POST /profile` — view and edit bio
- `GET /admin` — admin-only page listing all users

## Vulnerabilities (vulnerable/ → secure/)

| # | Bug | Where | OWASP Top 10 | Fix | Write-up |
|---|-----|-------|--------------|-----|----------|
| 1 | SQL Injection | `POST /login` | A03:2021 Injection | Parameterized queries | [docs/writeup.md](#bug-1---sql-injection-on-post-login) |
| 2 | SQL Injection | `GET /search` | A03:2021 Injection | Parameterized queries | [docs/writeup.md](#bug-2---sql-injection-on-get-search) |
| 3 | Reflected XSS | `GET /search` | A03:2021 Injection | Escape output + CSP | [docs/writeup.md](#bug-3---reflected-xss-on-get-search) |
| 4 | Stored XSS | Profile bio / note body | A03:2021 Injection | Escape output + CSP | [docs/writeup.md](#bug-4---stored-xss-profile-bio--note-body) |
| 5 | IDOR | `GET /notes/:id` | A01:2021 Broken Access Control | Ownership check | [docs/writeup.md](#bug-5---idor-on-get-notesid) |
| 6 | Weak password storage | Register / login | A02:2021 Cryptographic Failures | bcrypt hash/compare | [docs/writeup.md](#bug-6---weak-password-storage-plaintext-passwords) |
| 7 | Broken access control | `GET /admin` | A01:2021 Broken Access Control | Server-side session role | [docs/writeup.md](#bug-7---broken-access-control-on-get-admin) |

Full exploit steps and payloads: [`exploits/exploits.md`](exploits/exploits.md)

## Session handling

- `vulnerable/`: `user` and `role` stored in plain, client-editable cookies (no `httpOnly`/`sameSite`).
- `secure/`: a random session id stored in an `httpOnly`, `sameSite=strict` cookie; session data kept server-side in a `Map`.

## Acceptance criteria

- [x] Both apps start without errors and share the same routes
- [x] Every bug is exploitable on `vulnerable/`
- [x] Every exploit fails on `secure/`
- [x] `exploits/exploits.md` and `docs/writeup.md` cover all 7 bugs
- [x] Code is short and commented (`// VULNERABLE:` / `// FIXED:`)
- [x] No real data, no external services, no deployment config
