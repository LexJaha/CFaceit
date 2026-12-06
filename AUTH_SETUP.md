# CFaceit custom authentication — setup

The frontend and API should be deployed from this repository to the same Vercel project so the HttpOnly session cookie remains first-party. GitHub remains the source of truth.

## 1. Create the Vercel project
Import `LexJaha/CFaceit` from GitHub. Keep the project root at `/`. The repository's `api/auth.js` becomes `/api/auth`.

## 2. Add a PostgreSQL database
Connect a PostgreSQL provider (for example Neon) to the Vercel project. Use its pooled connection string as the encrypted `DATABASE_URL` environment variable for Production, Preview, and Development. Never commit database credentials.

## 3. Create the tables
Run the SQL in `db/schema.sql` once in the database provider's SQL editor.

## 4. Deploy and test
After deployment:
- `GET /api/auth?action=me` should return `{"authenticated":false}` before sign-in.
- Register with a unique email, a 3–20 character player name, and a password of at least 10 characters.
- Sign out and sign back in.
- Confirm the browser stores a Secure, HttpOnly, SameSite=Lax cookie named `__Host-cf_session`.

## Current limitations
- Email verification and password reset are not enabled until an email delivery provider is configured.
- The API intentionally returns generic login errors and applies a database-backed limit of eight attempts per email/IP bucket per 15-minute window.
- The API does not log passwords, session tokens, or database credentials.
- Keep the frontend and API on the same Vercel origin; do not use the GitHub Pages origin for production sign-in because cross-site cookies may be blocked.
