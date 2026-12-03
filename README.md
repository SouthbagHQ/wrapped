# Southbag Wrapped

Your year in fees. A personalized 2026 year-in-review for Southbag Online Banking
customers: money spent, fees paid, top fees, fee percentile, gambling losses and other
highlights, read live from the Banking ledger.

Live at https://wrapped.southbag.cc

## How it works

- Sign-in with Southbag Identity (dynamic PKCE client registration, same flow as
  scrobbler.southbag.cc). Sessions are opaque random tokens, stored hashed.
- Wrapped's sign-in state is four additive `wrapped_*` tables in the Banking D1
  database (the account is at the D1 limit). Stats are read-only SELECTs against the
  Banking tables; Wrapped never writes to Banking's own tables.
- Viewing costs a $5.00 fee, charged once per Wrapped session through Banking's
  `Billing` service-binding entrypoint (`charge`, idempotent per session) - Banking
  writes its own ledger; Wrapped never moves money itself. Customers with no Banking
  account are never charged (and never get an account opened for them): they get the
  'nothing to wrap' page for free.
- Signed-in users can download a portrait (9:16, 1080x1920) share card of their own
  stats, rendered client-side on a canvas, with social share links. The public landing
  page carries `og:`/`twitter:` meta with a branded, stat-free card (`public/og.png`).
- Deploy: `wrangler deploy` (needs the Southbag Cloudflare token and account ID, both
  already in `wrangler.jsonc`).

Kevin is watching.
