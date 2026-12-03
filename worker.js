// Southbag Wrapped: your year in fees. Sign-in via Southbag Identity (same dynamic
// PKCE client-registration flow as scrobbler.southbag.cc), then read-only stats
// computed live from the Banking database (BANKING_DB). Wrapped never writes to
// BANKING_DB and never moves money.

const issuer = 'https://identity.southbag.cc';
const oauth = {
  authorize: issuer + '/api/auth/oauth2/authorize',
  token: issuer + '/api/auth/oauth2/token',
  register: issuer + '/api/auth/oauth2/register',
  userinfo: issuer + '/api/auth/oauth2/userinfo',
};
const SCOPES = 'openid profile email';
const sessionCookie = 'southbag_wrapped_session';
const stateCookie = 'southbag_wrapped_oauth_state';
const sessionDays = 30;
// Viewing your own Wrapped is a premium paperwork product. Charged through Banking's Billing
// entrypoint (the same RPC Scrobbler uses), once per Wrapped session, recorded in the Banking
// ledger by Banking itself. Wrapped still never writes to BANKING_DB directly.
const VIEW_FEE_CENTS = 500;
const viewKey = tokenHash => `wrapped-2026-view:${tokenHash}`;

// Wrapped 2026: the year the bank finally noticed you.
const YEAR_START = Date.UTC(2026, 0, 1);
const YEAR_END = Date.UTC(2027, 0, 1);

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});
const cookie = (name, value, maxAge) =>
  `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const getCookie = (request, name) => request.headers.get('cookie')
  ?.split(';').map(v => v.trim().split('=')).find(([key]) => key === name)?.[1];
const redirect = (url, ...cookies) => {
  const headers = new Headers({ location: String(url) });
  for (const value of cookies) if (value) headers.append('set-cookie', value);
  return new Response(null, { status: 302, headers });
};
const randomToken = () => base64url(crypto.getRandomValues(new Uint8Array(32)));
const base64url = value => btoa(String.fromCharCode(...value))
  .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const sha256 = async value => {
  const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : value;
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
};

// ---------------------------------------------------------------------------
// Auth (same shape as scrobbler's src/lib/auth.ts)

async function registerClient(env, origin) {
  const redirectUri = origin + '/auth/callback';
  const response = await fetch(oauth.register, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Southbag Wrapped',
      client_uri: origin,
      redirect_uris: [redirectUri],
      post_logout_redirect_uris: [origin + '/'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: SCOPES,
    }),
  });
  const registered = await response.json().catch(() => ({}));
  if (!response.ok || !registered.client_id)
    throw new Error(registered.error_description || registered.error || 'Southbag Identity would not register us as a client.');
  await env.DB.prepare(`INSERT INTO wrapped_oauth_clients (origin, client_id, client_secret, redirect_uri, scope, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT (origin) DO UPDATE SET client_id = excluded.client_id, client_secret = excluded.client_secret,
      redirect_uri = excluded.redirect_uri, scope = excluded.scope`)
    .bind(origin, registered.client_id, registered.client_secret || '', redirectUri, SCOPES, Date.now()).run();
}

async function getClient(env, origin) {
  const existing = await env.DB.prepare('SELECT * FROM wrapped_oauth_clients WHERE origin = ?').bind(origin).first();
  if (!existing || existing.scope !== SCOPES) await registerClient(env, origin);
  return env.DB.prepare('SELECT * FROM wrapped_oauth_clients WHERE origin = ?').bind(origin).first();
}

async function login(request, env) {
  const origin = new URL(request.url).origin;
  const client = await getClient(env, origin);
  const state = randomToken();
  const verifier = randomToken();
  const nonce = randomToken();
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM wrapped_oauth_states WHERE expires_at < ?').bind(now),
    env.DB.prepare('INSERT INTO wrapped_oauth_states (state, origin, verifier, nonce, return_to, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(state, origin, verifier, nonce, '/', now + 10 * 60 * 1000),
  ]);
  const target = new URL(oauth.authorize);
  target.search = new URLSearchParams({
    response_type: 'code',
    client_id: client.client_id,
    redirect_uri: client.redirect_uri,
    scope: SCOPES,
    state,
    nonce,
    code_challenge: await sha256(verifier),
    code_challenge_method: 'S256',
  }).toString();
  return redirect(target.toString(), cookie(stateCookie, state, 600));
}

const loginFailed = (origin, reason) =>
  redirect(`${origin}/?login_error=${encodeURIComponent(reason)}`, cookie(stateCookie, '', 0));

async function callback(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state');
  if (!state || state !== getCookie(request, stateCookie)) return loginFailed(url.origin, 'invalid_state');

  const pending = await env.DB.prepare('SELECT * FROM wrapped_oauth_states WHERE state = ?').bind(state).first();
  await env.DB.prepare('DELETE FROM wrapped_oauth_states WHERE state = ?').bind(state).run();
  if (!pending || pending.expires_at < Date.now()) return loginFailed(url.origin, 'expired');
  if (url.searchParams.get('error')) return loginFailed(url.origin, url.searchParams.get('error'));
  const iss = url.searchParams.get('iss');
  if (iss && iss !== issuer) return loginFailed(url.origin, 'wrong_issuer');

  const client = await getClient(env, pending.origin);
  const code = url.searchParams.get('code');
  if (!code) return loginFailed(url.origin, 'missing_code');

  const headers = { 'content-type': 'application/x-www-form-urlencoded', origin: issuer };
  if (client.client_secret) headers.authorization = 'Basic ' + btoa(client.client_id + ':' + client.client_secret);
  const tokenResponse = await fetch(oauth.token, {
    method: 'POST',
    headers,
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: client.client_id,
      redirect_uri: client.redirect_uri,
      code_verifier: pending.verifier,
    }),
  });
  const tokens = await tokenResponse.json().catch(() => ({}));
  if (!tokenResponse.ok || !tokens.access_token) return loginFailed(url.origin, 'token_exchange');

  const profileResponse = await fetch(oauth.userinfo, { headers: { authorization: `Bearer ${tokens.access_token}` } });
  const profile = await profileResponse.json().catch(() => null);
  if (!profileResponse.ok || !profile?.sub) return loginFailed(url.origin, 'userinfo');

  const now = Date.now();
  const name = (profile.name || profile.given_name || profile.email?.split('@')[0] || 'Valued Customer').slice(0, 50);
  await env.DB.prepare(`INSERT INTO wrapped_users (id, name, email, picture, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT (id) DO UPDATE SET name = excluded.name, email = excluded.email, picture = excluded.picture, updated_at = excluded.updated_at`)
    .bind(profile.sub, name, profile.email || null, profile.picture || null, now, now).run();

  const token = randomToken();
  await env.DB.prepare('INSERT INTO wrapped_sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256(token), profile.sub, now + sessionDays * 86400000, now).run();
  return redirect(pending.origin + '/',
    cookie(sessionCookie, token, sessionDays * 86400), cookie(stateCookie, '', 0));
}

async function logout(request, env) {
  const token = getCookie(request, sessionCookie);
  if (token) await env.DB.prepare('DELETE FROM wrapped_sessions WHERE token_hash = ?').bind(await sha256(token)).run();
  return redirect(new URL(request.url).origin + '/', cookie(sessionCookie, '', 0));
}

async function sessionUser(request, env) {
  const token = getCookie(request, sessionCookie);
  if (!token) return null;
  const hash = await sha256(token);
  const row = await env.DB.prepare(
    'SELECT wrapped_users.id, wrapped_users.name, wrapped_users.email, wrapped_users.picture, wrapped_sessions.expires_at FROM wrapped_sessions JOIN wrapped_users ON wrapped_users.id = wrapped_sessions.user_id WHERE wrapped_sessions.token_hash = ?'
  ).bind(hash).first();
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    await env.DB.prepare('DELETE FROM wrapped_sessions WHERE token_hash = ?').bind(hash).run();
    return null;
  }
  const { expires_at, ...user } = row;
  return { user, tokenHash: hash };
}

// ---------------------------------------------------------------------------
// Wrapped stats. Everything below only SELECTs from BANKING_DB.

const first = (db, sql, ...binds) => db.prepare(sql).bind(...binds).first();
const all = (db, sql, ...binds) => db.prepare(sql).bind(...binds).all().then(r => r.results || []);

async function wrappedStats(env, user) {
  const db = env.DB;
  const uid = user.id;

  const account = await first(db,
    'SELECT balance, account_number, tier, status, strikes, inventory FROM accounts WHERE user_id = ?', uid);
  if (!account) return { has_account: false };

  const txns = await all(db,
    `SELECT amount, kind, description, created_at FROM transactions
     WHERE user_id = ? AND created_at >= ? AND created_at < ? ORDER BY created_at`, uid, YEAR_START, YEAR_END);

  // Reversals are corrections (including one famous astronomical one); leave them out of the money math.
  const real = txns.filter(t => t.kind !== 'reversal');
  const fees = real.filter(t => t.kind === 'fee' && t.amount < 0);
  const outflows = real.filter(t => t.amount < 0 && t.kind !== 'fee');
  const inflows = real.filter(t => t.amount > 0);

  const sum = rows => rows.reduce((total, t) => total + Math.abs(t.amount), 0);
  const feesPaid = sum(fees);
  const moneySpent = sum(outflows);
  const moneyIn = sum(inflows);

  const byDescription = new Map();
  for (const fee of fees) {
    const entry = byDescription.get(fee.description) || { description: fee.description, count: 0, total: 0 };
    entry.count += 1;
    entry.total += Math.abs(fee.amount);
    byDescription.set(fee.description, entry);
  }
  const topFees = [...byDescription.values()].sort((a, b) => b.total - a.total).slice(0, 5);

  const biggestCharge = real.filter(t => t.amount < 0 && t.kind !== 'fee')
    .sort((a, b) => a.amount - b.amount)[0] || null;
  const biggestFee = fees.slice().sort((a, b) => a.amount - b.amount)[0] || null;

  const byDay = new Map();
  for (const t of real) {
    if (t.amount >= 0) continue;
    const day = new Date(t.created_at).toISOString().slice(0, 10);
    byDay.set(day, (byDay.get(day) || 0) + Math.abs(t.amount));
  }
  const busiestDay = [...byDay.entries()].sort((a, b) => b[1] - a[1])[0] || null;

  const gambling = real.filter(t => t.amount < 0 &&
    /coinflip lost|slots|card game|table fee|machine rental/i.test(t.description));

  const firstTxn = txns[0] || null;

  // Extras, all read-only lookups against the economy tables.
  const [job, loanAgg, crypto, lottery, heists] = await Promise.all([
    first(db, 'SELECT title, salary, hired_at FROM jobs WHERE user_id = ?', uid),
    first(db, `SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN status = 'active' THEN total_owed ELSE 0 END), 0) owed
               FROM loans WHERE user_id = ?`, uid),
    all(db, 'SELECT coin, amount FROM crypto_holdings WHERE user_id = ?', uid),
    first(db, 'SELECT COUNT(*) n FROM lottery_tickets WHERE user_id = ?', uid),
    first(db, 'SELECT COUNT(*) n FROM heists WHERE started_by = ? OR participants LIKE ?', uid, `%"${uid}"%`),
  ]);

  // Fees percentile: how your fee total ranks against every other account holder this year.
  const feeTotals = await all(db,
    `SELECT user_id, SUM(-amount) total FROM transactions
     WHERE kind = 'fee' AND amount < 0 AND created_at >= ? AND created_at < ? GROUP BY user_id`, YEAR_START, YEAR_END);
  const below = feeTotals.filter(row => row.total < feesPaid).length;
  const percentile = feeTotals.length ? Math.round((below / feeTotals.length) * 100) : 0;

  // Our own viewing fees land as 'subscription' charges with the product prefix Banking adds.
  const viewingFees = real.filter(t => typeof t.description === 'string' && t.description.startsWith('Southbag Wrapped:'));

  let inventory = [];
  try { inventory = JSON.parse(account.inventory || '[]'); } catch { inventory = []; }

  return {
    has_account: true,
    year: 2026,
    generated_at: Date.now(),
    holder: { name: user.name, account_number: account.account_number, tier: account.tier },
    balance: account.balance,
    status: account.status,
    strikes: account.strikes || 0,
    inventory_count: Array.isArray(inventory) ? inventory.length : 0,
    transactions: real.length,
    first_activity: firstTxn?.created_at || null,
    fees_paid: feesPaid,
    fee_count: fees.length,
    top_fees: topFees,
    fees_percentile: percentile,
    fee_payers: feeTotals.length,
    money_spent: moneySpent,
    money_in: moneyIn,
    biggest_charge: biggestCharge && { amount: Math.abs(biggestCharge.amount), description: biggestCharge.description, at: biggestCharge.created_at },
    biggest_fee: biggestFee && { amount: Math.abs(biggestFee.amount), description: biggestFee.description, at: biggestFee.created_at },
    busiest_day: busiestDay && { day: busiestDay[0], total: busiestDay[1] },
    gambling_losses: sum(gambling),
    gambling_count: gambling.length,
    viewing_fees_paid: sum(viewingFees),
    viewing_fee_count: viewingFees.length,
    job: job && { title: job.title, salary: job.salary },
    loans_taken: loanAgg?.n || 0,
    loans_owed: loanAgg?.owed || 0,
    crypto: crypto.filter(c => c.amount > 0).map(c => ({ coin: c.coin, amount: c.amount })),
    lottery_tickets: lottery?.n || 0,
    heists: heists?.n || 0,
  };
}

// ---------------------------------------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === '/auth/login') return await login(request, env);
      if (url.pathname === '/auth/callback') return await callback(request, env);
      if (url.pathname === '/auth/logout') return await logout(request, env);
      if (url.pathname === '/api/me') {
        const session = await sessionUser(request, env);
        return session ? json({ signed_in: true, user: { name: session.user.name, picture: session.user.picture } })
          : json({ signed_in: false }, 401);
      }
      if (url.pathname === '/api/wrapped') {
        const session = await sessionUser(request, env);
        if (!session) return json({ error: 'sign_in_required' }, 401);
        // Never charge (or open an account for) someone with no Banking account: they get the
        // 'nothing to wrap' page for free, the one act of mercy on the books.
        const account = await first(env.DB, 'SELECT 1 AS present FROM accounts WHERE user_id = ?', session.user.id);
        if (!account) return json({ has_account: false });
        const paid = await first(env.DB, 'SELECT 1 AS present FROM transactions WHERE idempotency_key = ?', viewKey(session.tokenHash));
        if (!paid) return json({ error: 'payment_required', fee_cents: VIEW_FEE_CENTS }, 402);
        return json(await wrappedStats(env, session.user));
      }
      if (url.pathname === '/api/unlock') {
        if (request.method !== 'POST') return json({ error: 'method_not_allowed' }, 405);
        const session = await sessionUser(request, env);
        if (!session) return json({ error: 'sign_in_required' }, 401);
        const account = await first(env.DB, 'SELECT 1 AS present FROM accounts WHERE user_id = ?', session.user.id);
        if (!account) return json({ error: 'no_account' }, 404);
        if (!env.BANKING) return json({ error: 'billing_unavailable' }, 503);
        try {
          const result = await env.BANKING.charge({
            userId: session.user.id,
            email: session.user.email,
            name: session.user.name,
            amount: VIEW_FEE_CENTS,
            product: 'Southbag Wrapped',
            description: 'Wrapped viewing fee',
            idempotencyKey: viewKey(session.tokenHash),
          });
          return json({ ok: true, balance: result.balance, duplicate: result.duplicate || false });
        } catch (error) {
          const detail = String(error && error.message || error);
          if (/frozen/i.test(detail)) return json({ error: 'frozen', detail }, 423);
          return json({ error: 'charge_failed', detail }, 502);
        }
      }
      if (url.pathname === '/health') return json({ ok: true, service: 'southbag-wrapped' });
      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: 'internal', detail: String(error && error.message || error) }, 500);
    }
  },
};
