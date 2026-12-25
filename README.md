# GLOBAL JOB — full portal on Vercel

Live: https://global-job-account.vercel.app
Deep links: /?start=create  /?start=apply  /?start=profile

The entire GLOBAL JOB website now runs on Vercel (WordPress.com suspended
globaljobindia.wordpress.com on 2026-12-25; owner chose to shift fully to
Vercel). One link is the whole website: homepage with animated banner
slideshow (CSS crossfade of banner1-4.webp), search/filter, all 20 job
categories with detail views, How It Works, India Jobs, International
Jobs, Registration & Payment (India ₹500 by owner's official BharatPe UPI QR
— UPI ID BHARATPE2M0Y0P9O2Z29946@unitype, payee SAHIL KUMAR BAIRWA,
verified by decoding the QR on 2026-12-25; United States $1.13 Binance
QR still placeholder, US payment collection not enabled; manual admin
verification, no auto-approval), FAQ, Contact Support, and policies (Terms, Privacy, Refund,
Registration Fee, Payment Verification, Job Application). English-only.
Footer: © 2024–2027 GLOBAL JOB. All Rights Reserved.

- Vercel project: global-job-account (Hobby)
- Storage: private Vercel Blob store "global-job-db" (bom1), one JSON
  record per object (users/, index/, sessions/, applications/,
  payments/, contacts/). Contact form messages are stored in contacts/
  and shown in the Admin panel.
- API: api/index.js (single serverless function; vercel.json rewrites
  /api/* to it). Frontend: public/index.html + logo.webp + banner1-4.webp +
  india-upi-qr.webp (owner's India UPI QR, cropped/compressed, decode-verified)
  (compressed from ~/workspace/global-job-banners/).
- Security: PBKDF2-HMAC-SHA256 100k iterations, per-user salt; session
  cookie HttpOnly; Secure; SameSite=Lax; only SHA-256 token hash stored;
  generic login errors; same-origin check; server-checked admin.
- Admin: project env GLOBAL_JOB_ADMIN_USERNAME=ranuoffical22. Sahil
  registers with username ranuoffical22 and his own password; he is
  admin immediately.
- Redeploy note: connector arguments have a ~128 KB OS limit, so deploy
  in two create_deployment calls — first a preview (omit target) with
  text files + logo/banner1/banner2 inline, then production with those
  three as SHA references plus banner3/banner4 inline. Text files are
  sent with blank lines/indentation stripped.
- Local tests: npm test (in-memory store, GJ_LOCAL_DB=1) — 4/4 pass,
  including contact message stored + admin-only visibility.
- 2026-12-25 fix: no Admin entry in header corner for anyone; Admin Panel
  link lives inside the account (⋮) menu and renders only for the admin
  account; login lands on profile. Phone-size CSS added (<=640px and
  <=400px breakpoints: compact header/nav, smaller hero, stacked search,
  full-width card buttons, 16px inputs, no horizontal overflow).

Note: logo.webp, banner1-4.webp and india-upi-qr.webp image assets are served on the live site but are not included in this repository snapshot (binary files). Add them under public/ when redeploying from source.

- 2026-12-25 login fix: login accepts username OR email (any case, spaces
  trimmed); duplicate registration message points to Log In / Forgot
  Password; orphan username/email indexes from an interrupted registration
  no longer block the owner, and login repairs missing indexes by scanning
  user records. Forgot Password OTP flow added (6-digit code, hashed at
  rest, 10-minute expiry, 5 attempts, 1 code/minute, sessions invalidated
  on reset). Email sending needs ONE free provider credential in Vercel
  env vars: BREVO_API_KEY + GLOBAL_JOB_MAIL_FROM (verified sender email,
  recommended, works without an own domain) OR RESEND_API_KEY +
  GLOBAL_JOB_MAIL_FROM (verified domain sender). Until set, the API
  honestly returns "Password reset email is not set up yet" (503).
