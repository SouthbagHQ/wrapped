-- Southbag Wrapped: sign-in state only. All year-in-review stats are read live
-- out of the Banking database (bound as BANKING_DB); this database stores nothing
-- about anyone's money.

-- The first login from an origin registers a public PKCE client with Southbag Identity
-- (dynamic client registration) and remembers it here.
CREATE TABLE IF NOT EXISTS wrapped_oauth_clients (
  origin TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  client_secret TEXT NOT NULL DEFAULT '',
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS wrapped_oauth_states (
  state TEXT PRIMARY KEY,
  origin TEXT NOT NULL,
  verifier TEXT NOT NULL,
  nonce TEXT NOT NULL,
  return_to TEXT,
  expires_at INTEGER NOT NULL
);

-- Sessions are opaque random tokens; only the hash is stored.
CREATE TABLE IF NOT EXISTS wrapped_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX wrapped_sessions_user ON wrapped_sessions(user_id);

-- Bare-minimum profile cache so the page can greet the account holder.
CREATE TABLE IF NOT EXISTS wrapped_users (
  id TEXT PRIMARY KEY,              -- Southbag Identity sub
  name TEXT NOT NULL,
  email TEXT,
  picture TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
