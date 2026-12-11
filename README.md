# Personal Hisab

Private personal finance app (Bangla/English): accounts, business daily balance, dues & loans, budgets, goals, reports.

## Security model
- Login with **username + password** (scrypt-hashed on the server) and optional **2-step verification** (TOTP — Google/Microsoft Authenticator).
- Data is stored only in your **private Upstash Redis** database connected to this Vercel project; nothing is kept in the browser.
- Wrong password 8 times → login blocked for 15 minutes. Changing the password logs out every other device.
- Every change keeps a daily backup on the server (last 30 days), downloadable from Settings.
- Security headers (HSTS, CSP, no framing) are set in `vercel.json`.

## One-time setup (Vercel dashboard)
1. Project → **Storage** → **Create Database** → **Upstash for Redis** (free) → connect it to this project.
2. Project → **Settings → Environment Variables** → add `HISAB_SETUP_CODE` = a secret code only you know.
3. Redeploy (`vercel --prod`). Open the site → **Create account** with the setup code.

Files: `index.html` (app), `api/hisab.js` (private API), `vercel.json` (headers), `manifest.webmanifest` + icons (Add to Home Screen).
