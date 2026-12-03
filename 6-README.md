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
  Banking tables; Wrapped never moves money and never writes to Banking's own tables.
- Deploy: `wrangler deploy` (needs the Southbag Cloudflare token and account ID, both
  already in `wrangler.jsonc`).

Kevin is watching.
