CREATE TABLE IF NOT EXISTS users (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username   text NOT NULL UNIQUE,
  phone_hash bytea NOT NULL UNIQUE,          -- HMAC of phone number, never the number itself
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS devices (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  auth_pub     bytea NOT NULL,               -- ed25519 key used only to sign in
  identity_key bytea NOT NULL,               -- public Signal identity key
  spk_id int NOT NULL, spk_pub bytea NOT NULL, spk_sig bytea NOT NULL,
  kpk_id int NOT NULL, kpk_pub bytea NOT NULL, kpk_sig bytea NOT NULL,
  push_token   text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz
);
CREATE TABLE IF NOT EXISTS one_time_prekeys (
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  key_id    int NOT NULL,
  pub       bytea NOT NULL,
  PRIMARY KEY (device_id, key_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash bytea PRIMARY KEY,              -- only a hash of the token is stored
  device_id  uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_challenges (
  device_id  uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  nonce      bytea NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS otp_codes (
  phone_hash bytea PRIMARY KEY,
  code_hash  bytea NOT NULL,
  expires_at timestamptz NOT NULL,
  attempts   int NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS allowed_phones (
  phone_hash bytea PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS message_queue (
  id          bigserial PRIMARY KEY,
  to_device   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  from_device uuid NOT NULL,
  ciphertext  bytea NOT NULL,                 -- opaque encrypted payload; the server cannot read it
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL DEFAULT now() + interval '30 days'
);
CREATE INDEX IF NOT EXISTS mq_to ON message_queue(to_device, id);
