package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

type PreKey struct {
	ID        int32  `json:"id"`
	Public    []byte `json:"public"`
	Signature []byte `json:"signature,omitempty"`
}

type DeviceKeys struct {
	AuthPublicKey  []byte   `json:"auth_public_key"`
	IdentityKey    []byte   `json:"identity_key"`
	SignedPreKey   PreKey   `json:"signed_pre_key"`
	KyberPreKey    PreKey   `json:"kyber_pre_key"`
	OneTimePreKeys []PreKey `json:"one_time_pre_keys"`
}

// NOTE: the server cannot verify Signal signatures (it has no Signal library).
// Clients verify prekey signatures themselves before starting a session.
func validSigned(p PreKey, minPub, maxPub int) bool {
	return len(p.Public) >= minPub && len(p.Public) <= maxPub && len(p.Signature) == 64
}

func (d *DeviceKeys) validate() string {
	switch {
	case len(d.AuthPublicKey) != ed25519.PublicKeySize:
		return "bad auth_public_key"
	case len(d.IdentityKey) != 33:
		return "bad identity_key"
	case !validSigned(d.SignedPreKey, 33, 33):
		return "bad signed_pre_key"
	case !validSigned(d.KyberPreKey, 1, 2048):
		return "bad kyber_pre_key"
	case len(d.OneTimePreKeys) > 100:
		return "too many one_time_pre_keys"
	}
	for _, k := range d.OneTimePreKeys {
		if len(k.Public) != 33 {
			return "bad one_time_pre_key"
		}
	}
	return ""
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("POST /v1/otp/request", s.handleOTPRequest)
	mux.HandleFunc("POST /v1/register", s.handleRegister)
	mux.HandleFunc("POST /v1/auth/challenge", s.handleChallenge)
	mux.HandleFunc("POST /v1/auth/verify", s.handleVerify)
	mux.HandleFunc("PUT /v1/keys", s.auth(s.handlePutKeys))
	mux.HandleFunc("GET /v1/keys/{username}", s.auth(s.handleGetKeys))
	mux.HandleFunc("GET /v1/ws", s.auth(s.handleWS))
	mux.HandleFunc("GET /v1/prekeys/count", s.auth(s.handlePreKeyCount))
	mux.HandleFunc("POST /v1/messages/sealed", s.handleSealedSend)
	return noStore(mux)
}

// ---------- OTP ----------

func (s *Server) handleOTPRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Phone string `json:"phone"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	phone, ok := normalizePhone(req.Phone)
	if !ok {
		httpError(w, 400, "invalid phone number")
		return
	}
	if !s.lim.allow("otp-ip:"+s.clientIP(r), 10, time.Hour) || !s.lim.allow("otp-ph:"+phone, 3, 10*time.Minute) {
		httpError(w, 429, "too many requests")
		return
	}
	ph := hmacHash(s.cfg.Pepper, "phone", phone)
	var allowed bool
	if err := s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM allowed_phones WHERE phone_hash=$1)`, ph).Scan(&allowed); err != nil {
		httpError(w, 500, "server error")
		return
	}
	// Same answer whether or not the number is allowed, so outsiders cannot probe the list.
	if allowed {
		code := randomCode()
		_, err := s.db.Exec(r.Context(), `INSERT INTO otp_codes(phone_hash, code_hash, expires_at, attempts)
			VALUES ($1,$2, now()+interval '5 minutes', 0)
			ON CONFLICT (phone_hash) DO UPDATE SET code_hash=$2, expires_at=now()+interval '5 minutes', attempts=0`,
			ph, hmacHash(s.cfg.Pepper, "otp", phone, code))
		if err != nil {
			httpError(w, 500, "server error")
			return
		}
		s.sendOTP(phone, code)
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

// TODO(phase 3b): plug in a real SMS provider here.
func (s *Server) sendOTP(phone, code string) {
	if s.cfg.DevMode {
		log.Printf("DEV MODE OTP for %s: %s", phone, code)
		return
	}
	log.Printf("no SMS provider configured; OTP for a number was NOT sent")
}

func (s *Server) checkOTP(ctx context.Context, ph []byte, phone, code string) bool {
	var stored []byte
	err := s.db.QueryRow(ctx, `UPDATE otp_codes SET attempts = attempts + 1
		WHERE phone_hash=$1 AND expires_at > now() AND attempts < 5 RETURNING code_hash`, ph).Scan(&stored)
	if err != nil {
		return false
	}
	if subtle.ConstantTimeCompare(stored, hmacHash(s.cfg.Pepper, "otp", phone, code)) != 1 {
		return false
	}
	s.db.Exec(ctx, `DELETE FROM otp_codes WHERE phone_hash=$1`, ph)
	return true
}

// ---------- Registration and sign-in ----------

func issueToken(ctx context.Context, q execer, deviceID string) (string, error) {
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	_, err := q.Exec(ctx, `INSERT INTO sessions(token_hash, device_id, expires_at)
		VALUES ($1, $2::uuid, now()+interval '24 hours')`, sha256Sum([]byte(token)), deviceID)
	return token, err
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Phone    string     `json:"phone"`
		Code     string     `json:"code"`
		Username string     `json:"username"`
		Device   DeviceKeys `json:"device"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	phone, ok := normalizePhone(req.Phone)
	if !ok || !usernameRe.MatchString(req.Username) {
		httpError(w, 400, "invalid phone or username")
		return
	}
	if msg := req.Device.validate(); msg != "" {
		httpError(w, 400, msg)
		return
	}
	if !s.lim.allow("reg-ip:"+s.clientIP(r), 20, time.Hour) {
		httpError(w, 429, "too many requests")
		return
	}
	ctx := r.Context()
	ph := hmacHash(s.cfg.Pepper, "phone", phone)
	if !s.checkOTP(ctx, ph, phone, req.Code) {
		httpError(w, 401, "invalid or expired code")
		return
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		httpError(w, 500, "server error")
		return
	}
	defer tx.Rollback(ctx)

	var userID, deviceID string
	err = tx.QueryRow(ctx, `INSERT INTO users(username, phone_hash) VALUES ($1,$2) RETURNING id::text`,
		req.Username, ph).Scan(&userID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			httpError(w, 409, "username or phone already registered")
			return
		}
		httpError(w, 500, "server error")
		return
	}
	d := req.Device
	err = tx.QueryRow(ctx, `INSERT INTO devices(user_id, auth_pub, identity_key, spk_id, spk_pub, spk_sig, kpk_id, kpk_pub, kpk_sig)
		VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id::text`,
		userID, d.AuthPublicKey, d.IdentityKey, d.SignedPreKey.ID, d.SignedPreKey.Public, d.SignedPreKey.Signature,
		d.KyberPreKey.ID, d.KyberPreKey.Public, d.KyberPreKey.Signature).Scan(&deviceID)
	if err != nil {
		httpError(w, 500, "server error")
		return
	}
	for _, k := range d.OneTimePreKeys {
		if _, err := tx.Exec(ctx, `INSERT INTO one_time_prekeys(device_id, key_id, pub) VALUES ($1::uuid,$2,$3)
			ON CONFLICT DO NOTHING`, deviceID, k.ID, k.Public); err != nil {
			httpError(w, 500, "server error")
			return
		}
	}
	token, err := issueToken(ctx, tx, deviceID)
	if err != nil || tx.Commit(ctx) != nil {
		httpError(w, 500, "server error")
		return
	}
	writeJSON(w, 201, map[string]any{"user_id": userID, "device_id": deviceID, "token": token, "expires_in": 86400})
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !s.lim.allow("chal-ip:"+s.clientIP(r), 60, time.Minute) {
		httpError(w, 429, "too many requests")
		return
	}
	nonce := randomBytes(32)
	// If the device does not exist the insert fails; we still answer the same way.
	s.db.Exec(r.Context(), `INSERT INTO auth_challenges(device_id, nonce, expires_at)
		SELECT id, $2, now()+interval '2 minutes' FROM devices WHERE id=$1::uuid AND revoked_at IS NULL
		ON CONFLICT (device_id) DO UPDATE SET nonce=$2, expires_at=now()+interval '2 minutes'`, req.DeviceID, nonce)
	writeJSON(w, 200, map[string]any{"nonce": nonce})
}

// The client signs:  "mmm-auth-v1|" + device_id + "|" + nonce   with its ed25519 auth key.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID  string `json:"device_id"`
		Signature []byte `json:"signature"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var nonce, pub []byte
	err := s.db.QueryRow(ctx, `DELETE FROM auth_challenges c USING devices d
		WHERE c.device_id=$1::uuid AND d.id=c.device_id AND d.revoked_at IS NULL AND c.expires_at > now()
		RETURNING c.nonce, d.auth_pub`, req.DeviceID).Scan(&nonce, &pub)
	if err != nil {
		httpError(w, 401, "authentication failed")
		return
	}
	msg := append([]byte("mmm-auth-v1|"+req.DeviceID+"|"), nonce...)
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), msg, req.Signature) {
		httpError(w, 401, "authentication failed")
		return
	}
	token, err := issueToken(ctx, s.db, req.DeviceID)
	if err != nil {
		httpError(w, 500, "server error")
		return
	}
	writeJSON(w, 200, map[string]any{"token": token, "expires_in": 86400})
}

// ---------- Auth middleware ----------

type Caller struct{ DeviceID, UserID string }

func (s *Server) auth(next func(http.ResponseWriter, *http.Request, Caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			httpError(w, 401, "unauthorized")
			return
		}
		var c Caller
		err := s.db.QueryRow(r.Context(), `SELECT d.id::text, d.user_id::text FROM sessions s
			JOIN devices d ON d.id = s.device_id
			WHERE s.token_hash=$1 AND s.expires_at > now() AND d.revoked_at IS NULL`,
			sha256Sum([]byte(strings.TrimPrefix(h, "Bearer ")))).Scan(&c.DeviceID, &c.UserID)
		if err != nil {
			httpError(w, 401, "unauthorized")
			return
		}
		next(w, r, c)
	}
}

// ---------- Prekeys ----------

func (s *Server) handlePutKeys(w http.ResponseWriter, r *http.Request, c Caller) {
	var req struct {
		SignedPreKey   *PreKey  `json:"signed_pre_key"`
		KyberPreKey    *PreKey  `json:"kyber_pre_key"`
		OneTimePreKeys []PreKey `json:"one_time_pre_keys"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.OneTimePreKeys) > 100 || (req.SignedPreKey != nil && !validSigned(*req.SignedPreKey, 33, 33)) ||
		(req.KyberPreKey != nil && !validSigned(*req.KyberPreKey, 1, 2048)) {
		httpError(w, 400, "invalid keys")
		return
	}
	for _, k := range req.OneTimePreKeys {
		if len(k.Public) != 33 {
			httpError(w, 400, "invalid one-time key")
			return
		}
	}
	ctx := r.Context()
	var count int
	s.db.QueryRow(ctx, `SELECT count(*) FROM one_time_prekeys WHERE device_id=$1::uuid`, c.DeviceID).Scan(&count)
	if count+len(req.OneTimePreKeys) > 200 {
		httpError(w, 400, "too many stored one-time keys")
		return
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		httpError(w, 500, "server error")
		return
	}
	defer tx.Rollback(ctx)
	if p := req.SignedPreKey; p != nil {
		tx.Exec(ctx, `UPDATE devices SET spk_id=$2, spk_pub=$3, spk_sig=$4 WHERE id=$1::uuid`, c.DeviceID, p.ID, p.Public, p.Signature)
	}
	if p := req.KyberPreKey; p != nil {
		tx.Exec(ctx, `UPDATE devices SET kpk_id=$2, kpk_pub=$3, kpk_sig=$4 WHERE id=$1::uuid`, c.DeviceID, p.ID, p.Public, p.Signature)
	}
	for _, k := range req.OneTimePreKeys {
		tx.Exec(ctx, `INSERT INTO one_time_prekeys(device_id, key_id, pub) VALUES ($1::uuid,$2,$3) ON CONFLICT DO NOTHING`,
			c.DeviceID, k.ID, k.Public)
	}
	if err := tx.Commit(ctx); err != nil {
		httpError(w, 500, "server error")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) handlePreKeyCount(w http.ResponseWriter, r *http.Request, c Caller) {
	var n int
	s.db.QueryRow(r.Context(), `SELECT count(*) FROM one_time_prekeys WHERE device_id=$1::uuid`, c.DeviceID).Scan(&n)
	writeJSON(w, 200, map[string]int{"one_time_prekeys": n})
}

type Bundle struct {
	DeviceID     string  `json:"device_id"`
	IdentityKey  []byte  `json:"identity_key"`
	SignedPreKey PreKey  `json:"signed_pre_key"`
	KyberPreKey  PreKey  `json:"kyber_pre_key"`
	OneTimeKey   *PreKey `json:"one_time_pre_key,omitempty"`
}

func (s *Server) handleGetKeys(w http.ResponseWriter, r *http.Request, c Caller) {
	if !s.lim.allow("keys:"+c.UserID, 60, time.Minute) {
		httpError(w, 429, "too many requests")
		return
	}
	ctx := r.Context()
	rows, err := s.db.Query(ctx, `SELECT id::text, identity_key, spk_id, spk_pub, spk_sig, kpk_id, kpk_pub, kpk_sig
		FROM devices WHERE revoked_at IS NULL AND user_id = (SELECT id FROM users WHERE username=$1)`, r.PathValue("username"))
	if err != nil {
		httpError(w, 500, "server error")
		return
	}
	var bundles []Bundle
	for rows.Next() {
		var b Bundle
		if err := rows.Scan(&b.DeviceID, &b.IdentityKey, &b.SignedPreKey.ID, &b.SignedPreKey.Public, &b.SignedPreKey.Signature,
			&b.KyberPreKey.ID, &b.KyberPreKey.Public, &b.KyberPreKey.Signature); err != nil {
			rows.Close()
			httpError(w, 500, "server error")
			return
		}
		bundles = append(bundles, b)
	}
	rows.Close()
	if len(bundles) == 0 {
		httpError(w, 404, "user not found")
		return
	}
	for i := range bundles {
		var k PreKey
		// Take one one-time prekey and delete it in the same step, so it is never handed out twice.
		err := s.db.QueryRow(ctx, `DELETE FROM one_time_prekeys WHERE (device_id, key_id) = (
			SELECT device_id, key_id FROM one_time_prekeys WHERE device_id=$1::uuid
			ORDER BY key_id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING key_id, pub`, bundles[i].DeviceID).Scan(&k.ID, &k.Public)
		if err == nil {
			bundles[i].OneTimeKey = &k
		} else if !errors.Is(err, pgx.ErrNoRows) {
			httpError(w, 500, "server error")
			return
		}
	}
	writeJSON(w, 200, map[string]any{"devices": bundles})
}

// ---------- Sealed Sender (Unauthenticated Relay) ----------

func (s *Server) handleSealedSend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ToDevice   string `json:"to_device"`
		Ciphertext []byte `json:"ciphertext"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.ToDevice == "" || len(req.Ciphertext) == 0 || len(req.Ciphertext) > 65536 {
		httpError(w, 400, "invalid sealed payload")
		return
	}
	_, err := s.db.Exec(r.Context(),
		`INSERT INTO message_queue(to_device, from_device, ciphertext) VALUES ($1, NULL, $2)`,
		req.ToDevice, req.Ciphertext,
	)
	if err != nil {
		httpError(w, 400, "unknown recipient device")
		return
	}
	s.hub.wake(req.ToDevice)
	log.Printf("SEALED RELAY: delivered %d bytes to %s (sender hidden)", len(req.Ciphertext), req.ToDevice)
	writeJSON(w, 200, map[string]any{"status": "queued"})
}
