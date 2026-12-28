# 🔒 SafeGram

**A social feed where only your friends can actually read what you post.**

SafeGram looks like a Twitter-style timeline because it is one — register, follow, post, scroll a feed — except every post is individually sealed to its author and their current friends. Everyone else sees that it exists and nothing else: not a hidden permission flag, an actual absence of key material. Every cryptographic operation behind that — encryption, hashing, MACs, key exchange — is implemented from scratch, using **only asymmetric primitives**. No AES, no symmetric ciphers, no library crypto, anywhere.

Built as a final-year cryptography coursework project.

![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-4.x-000000?logo=express&logoColor=white)
![SQLite](https://img.shields.io/badge/better--sqlite3-SQLite-07405e?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/tests-49%20passing-brightgreen)
![Crypto](https://img.shields.io/badge/crypto-from--scratch-blueviolet)
![License](https://img.shields.io/badge/license-academic--project-lightgrey)

---

## Why SafeGram?

Most "encrypted" course projects encrypt data at rest and call it done — anyone logged in can still read anyone else's "secured" content, because the encryption never actually gated *who* could decrypt *what*. SafeGram closes that gap: a post isn't encrypted once, it's sealed **once per person allowed to read it**. Become friends with someone, and their future posts become readable. Nothing before that moment retroactively unlocks — the lock is real, not cosmetic.

## Features

- 🔐 **Friends-only encrypted feed** — each post gets one independent sealed envelope per recipient (author + current friends). No envelope, no key, no way to read it — visibly shown as locked ciphertext in the feed for anyone who isn't a friend.
- 🔑 **Two-factor login** — password + a time-based one-time code (RFC 6238 TOTP, from scratch), deliverable via an authenticator app, a CLI helper, *or* email.
- 🔁 **Key generation, storage, rotation & distribution** — every account's ECC key pair can be rotated on demand (old keys deactivated, never deleted) and looked up by anyone who needs it via a public key-lookup endpoint.
- 🛡️ **Tamper-evident storage (HMAC)** — every sensitive row carries its own integrity tag. Flip one byte in the database and the next read fails loudly — visibly, in the UI — instead of silently serving corrupted data.
- 👑 **Real role-based access control** — a full admin dashboard (user roles, post moderation, audit log), not a hidden JSON endpoint. Admin is an *administrative* privilege — it does not grant the ability to decrypt a post you're not a friend on.
- 🧮 **Asymmetric cryptography, from the ground up** — RSA-2048 (OAEP + PKCS#1 v1.5) and ECC P-256 (ECDH + ECDSA), combined into an ECIES-style hybrid scheme for posts. Every primitive — SHA-256, HMAC, big-integer modular arithmetic, TOTP — is hand-implemented, not imported.
- 🧑‍🤝‍🧑 **Friend requests** — send, accept, or decline a request; each friendship is what actually extends decryption access going forward.

## How It Works

```
Registration  ──▶  RSA-2048 keypair (server master) + ECC P-256 keypair (per user)
                    username / email / contact / TOTP secret encrypted with RSA-OAEP

Login         ──▶  password (PBKDF2-HMAC-SHA256) + TOTP or emailed one-time code
                    no session exists until BOTH checks pass

Posting       ──▶  for [author, ...current friends]:
                      seal(content) under that person's ECC key (ECIES hybrid)
                      → one independent, HMAC-tagged envelope per recipient

Reading       ──▶  does an envelope exist for *me* on this post?
                      yes → verify its MAC, decrypt, show it
                      no  → show it locked: a ciphertext snippet, nothing readable
```

Worth stating plainly rather than overselling: the server still holds every account's private key (itself encrypted under its own master RSA key), so this is a real *application-level* privacy boundary between users, enforced by which database rows exist at all — not a zero-trust, fully end-to-end system. No from-scratch, course-scope implementation reasonably claims that, and this one doesn't either.

## Getting Started

### Prerequisites

- Node.js 18 or 20 (LTS)
- A C++ build toolchain (needed by `better-sqlite3`'s native addon) — see Troubleshooting below

### Installation

```bash
git clone <this-repo-url>
cd SafeGram
npm install
cp .env.example .env
```

Open `.env` and set `SESSION_SECRET` to a long random string. Everything else has a sensible default for local development.

### Optional: email-delivered 2FA codes

By default, 2FA codes are printed to the server's own console — nothing else needs to be configured. To have them actually emailed too, add to `.env` (see `.env.example` for the full list and a step-by-step free Gmail setup):

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=youraddress@gmail.com
SMTP_PASS=your-16-character-app-password
```

### Running

```bash
node server.js
```

Visit `http://localhost:3000`. The database and schema are created automatically on first boot.

### Testing

```bash
npm test                               # unit + integration (crypto primitives, tamper detection)
npx playwright test --reporter=list    # end-to-end browser tests
```

### Troubleshooting

- **`better-sqlite3` fails to build:** Ubuntu/Debian — `sudo apt-get install -y build-essential python3`. macOS — `xcode-select --install`. Windows — use WSL2.
- **`npx playwright test` can't find a browser:** run `npx playwright install --with-deps chromium` once.

## Project Structure

```
SafeGram/
├── crypto/              # Every primitive, from scratch: bigint, SHA-256, HMAC,
│                         # RSA, ECC, ECIES, TOTP, chunked RSA, password hashing
│   └── tests/            # Known-answer / round-trip tests for each primitive
├── lib/                  # Key management, per-field encryption, post sealing,
│                         # friendship logic, email delivery
├── middleware/           # Session store, session validation, RBAC guard
├── routes/                # auth, posts, profile, friends, keys, admin, health
├── db/                   # Schema + idempotent migration runner
├── public/               # Registration/login/feed/profile/friends/admin pages,
│   └── js/app.js          # and all client-side logic
├── scripts/              # CLI helpers (generate a 2FA code without a phone)
└── tests/                # e2e (Playwright) and integration (Jest) tests
```

## Security Design Notes

- **No symmetric ciphers anywhere.** Every `require('crypto')` call in the codebase uses only `randomBytes` (CSPRNG entropy) and `timingSafeEqual` (constant-time comparison) — the two Node built-ins explicitly permitted by this project's own rules. No built-in hashing, HMAC, cipher, or key generation function is ever called.
- **Two independent asymmetric algorithms, used for genuinely different parts** — RSA-2048 for all account/profile data and master-key operations; ECC P-256 (+ RSA hybrid) specifically for post content.
- **Passwords never stored, ever** — only a salted, iterated PBKDF2-HMAC-SHA256 output.
- **Sessions are opaque and hashed** — the raw session token is never persisted; a stolen database alone cannot be replayed as a valid cookie. Sessions are additionally bound to the IP and User-Agent recorded at login.
- **A full requirement-by-requirement compliance breakdown** (file, function, and UI location for each of the 12 mandatory course requirements) is maintained separately in the project's submission documents.

## Team

| Member | Primary focus |
|---|---|
| **Minhaz** | Cryptography core (RSA, ECC, ECIES, SHA-256, HMAC, TOTP, from-scratch), key management, post-encryption architecture |
| **Farhan** | Backend: routes, sessions, database schema, RBAC, email delivery |
| **Deb** | Frontend, UX, and the full test harness (unit, integration, end-to-end) |

## License

Academic coursework project — not licensed for external/commercial use.