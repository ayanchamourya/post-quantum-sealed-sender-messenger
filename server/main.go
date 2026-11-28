package main

import (
	"context"
	_ "embed"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

type Config struct {
	DatabaseURL string
	Addr        string
	Pepper      []byte
	DevMode     bool
	TrustProxy  bool
}

type Server struct {
	db  *pgxpool.Pool
	cfg Config
	lim *limiter
	hub *Hub
}

func loadConfig() (Config, error) {
	c := Config{
		DatabaseURL: os.Getenv("MMM_DATABASE_URL"),
		Addr:        os.Getenv("MMM_ADDR"),
		Pepper:      []byte(os.Getenv("MMM_PEPPER")),
		DevMode:     os.Getenv("MMM_DEV_MODE") == "true",
		TrustProxy:  os.Getenv("MMM_TRUST_PROXY") == "true",
	}
	if c.Addr == "" {
		c.Addr = "127.0.0.1:8080"
	}
	if c.DatabaseURL == "" {
		return c, fmt.Errorf("MMM_DATABASE_URL is required")
	}
	if len(c.Pepper) < 32 {
		return c, fmt.Errorf("MMM_PEPPER must be at least 32 characters")
	}
	return c, nil
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("database error: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("cannot reach database: %v", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		log.Fatalf("schema error: %v", err)
	}

	// Admin command:  go run . allow +919876543210
	if len(os.Args) >= 3 && os.Args[1] == "allow" {
		phone, ok := normalizePhone(os.Args[2])
		if !ok {
			log.Fatal("phone must look like +919876543210")
		}
		_, err := pool.Exec(ctx, `INSERT INTO allowed_phones(phone_hash) VALUES ($1) ON CONFLICT DO NOTHING`,
			hmacHash(cfg.Pepper, "phone", phone))
		if err != nil {
			log.Fatalf("allow failed: %v", err)
		}
		fmt.Println("number added to the allowlist")
		return
	}

	if len(os.Args) >= 3 && os.Args[1] == "code" {
		// Admin command: go run . code +919876543210   (prints a one-time code, valid 7 days)
		phone, ok := normalizePhone(os.Args[2])
		if !ok {
			log.Fatal("phone must look like +919876543210")
		}
		ph := hmacHash(cfg.Pepper, "phone", phone)
		code := randomCode()
		_, e1 := pool.Exec(ctx, `INSERT INTO allowed_phones(phone_hash) VALUES ($1) ON CONFLICT DO NOTHING`, ph)
		_, e2 := pool.Exec(ctx, `INSERT INTO otp_codes(phone_hash, code_hash, expires_at, attempts)
			VALUES ($1,$2, now()+interval '7 days', 0)
			ON CONFLICT (phone_hash) DO UPDATE SET code_hash=$2, expires_at=now()+interval '7 days', attempts=0`,
			ph, hmacHash(cfg.Pepper, "otp", phone, code))
		if e1 != nil || e2 != nil {
			log.Fatalf("failed: %v %v", e1, e2)
		}
		fmt.Println("Give this one-time code to the person (valid 7 days):", code)
		return
	}

	s := &Server{db: pool, cfg: cfg, lim: newLimiter(), hub: newHub()}
	go s.janitor(ctx)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Printf("MMM server listening on %s (dev mode: %v)", cfg.Addr, cfg.DevMode)
	log.Fatal(srv.ListenAndServe())
}
