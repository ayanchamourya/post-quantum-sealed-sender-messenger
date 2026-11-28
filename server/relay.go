package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/jackc/pgx/v5"
)

// ---- Hub: which devices are connected right now ----

type client struct {
	wake   chan struct{}
	cancel context.CancelFunc
}

type Hub struct {
	mu sync.Mutex
	m  map[string]*client
}

func newHub() *Hub { return &Hub{m: map[string]*client{}} }

func (h *Hub) register(id string, c *client) {
	h.mu.Lock()
	if old, ok := h.m[id]; ok {
		old.cancel() // a device has only one live connection
	}
	h.m[id] = c
	h.mu.Unlock()
}

func (h *Hub) unregister(id string, c *client) {
	h.mu.Lock()
	if h.m[id] == c {
		delete(h.m, id)
	}
	h.mu.Unlock()
}

func (h *Hub) wake(id string) {
	h.mu.Lock()
	c := h.m[id]
	h.mu.Unlock()
	if c != nil {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

// ---- WebSocket relay ----

type inFrame struct {
	Type       string  `json:"type"`
	ID         string  `json:"id"`
	To         string  `json:"to_device"`
	Ciphertext []byte  `json:"ciphertext"`
	AckIDs     []int64 `json:"ids"`
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request, c Caller) {
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Time{})
	rc.SetWriteDeadline(time.Time{})
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(512 << 10)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cl := &client{wake: make(chan struct{}, 1), cancel: cancel}
	s.hub.register(c.DeviceID, cl)
	defer s.hub.unregister(c.DeviceID, cl)
	go s.pump(ctx, conn, c.DeviceID, cl)

	for {
		var f inFrame
		if err := wsjson.Read(ctx, conn, &f); err != nil {
			return
		}
		switch f.Type {
		case "send":
			s.handleSend(ctx, conn, c, f)
		case "ack":
			if len(f.AckIDs) > 0 && len(f.AckIDs) <= 500 {
				s.db.Exec(ctx, `DELETE FROM message_queue WHERE to_device=$1::uuid AND id = ANY($2)`, c.DeviceID, f.AckIDs)
			}
		case "ping":
			wsjson.Write(ctx, conn, map[string]string{"type": "pong"})
		}
	}
}

func (s *Server) handleSend(ctx context.Context, conn *websocket.Conn, c Caller, f inFrame) {
	reply := func(status, msg string, qid int64) {
		wsjson.Write(ctx, conn, map[string]any{"type": "sent", "id": f.ID, "status": status, "error": msg, "queue_id": qid})
	}
	if len(f.Ciphertext) == 0 || len(f.Ciphertext) > 256<<10 {
		reply("error", "bad ciphertext size", 0)
		return
	}
	if !s.lim.allow("send:"+c.DeviceID, 300, time.Minute) {
		reply("error", "rate limited", 0)
		return
	}
	var queued int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM message_queue WHERE to_device=$1::uuid`, f.To).Scan(&queued); err != nil {
		reply("error", "unknown recipient", 0)
		return
	}
	if queued >= 5000 {
		reply("error", "recipient queue full", 0)
		return
	}
	var qid int64
	err := s.db.QueryRow(ctx, `INSERT INTO message_queue(to_device, from_device, ciphertext)
		SELECT id, $2::uuid, $3 FROM devices WHERE id=$1::uuid AND revoked_at IS NULL RETURNING id`,
		f.To, c.DeviceID, f.Ciphertext).Scan(&qid)
	if errors.Is(err, pgx.ErrNoRows) {
		reply("error", "unknown recipient", 0)
		return
	}
	if err != nil {
		reply("error", "server error", 0)
		return
	}
	s.hub.wake(f.To)
	reply("queued", "", qid)
}

// pump delivers queued messages to a connected device, and again whenever it is woken.
// Messages stay in the queue until the device acknowledges them, so nothing is lost
// if the connection drops. Clients must ignore duplicates by message id.
func (s *Server) pump(ctx context.Context, conn *websocket.Conn, deviceID string, cl *client) {
	var last int64
	for {
		for {
			n, err := s.flush(ctx, conn, deviceID, &last)
			if err != nil {
				cl.cancel()
				return
			}
			if n < 100 {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-cl.wake:
		case <-time.After(30 * time.Second):
		}
	}
}

func (s *Server) flush(ctx context.Context, conn *websocket.Conn, deviceID string, last *int64) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT id, from_device::text, ciphertext, created_at FROM message_queue
		WHERE to_device=$1::uuid AND id > $2 ORDER BY id LIMIT 100`, deviceID, *last)
	if err != nil {
		return 0, err
	}
	type item struct {
		id   int64
		from *string
		ct   []byte
		at   time.Time
	}
	var batch []item
	for rows.Next() {
		var x item
		if err := rows.Scan(&x.id, &x.from, &x.ct, &x.at); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, x := range batch {
		var payload map[string]any
		if x.from == nil {
			payload = map[string]any{"type": "sealed_message", "id": x.id, "ciphertext": x.ct, "sent_at": x.at.Unix()}
		} else {
			payload = map[string]any{"type": "message", "id": x.id, "from_device": *x.from, "ciphertext": x.ct, "sent_at": x.at.Unix()}
		}
		err := wsjson.Write(ctx, conn, payload)
		if err != nil {
			return 0, err
		}
		*last = x.id
	}
	return len(batch), nil
}

// janitor removes expired data every 10 minutes (minimal retention).
func (s *Server) janitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.db.Exec(ctx, `DELETE FROM message_queue WHERE expires_at < now()`)
			s.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
			s.db.Exec(ctx, `DELETE FROM otp_codes WHERE expires_at < now()`)
			s.db.Exec(ctx, `DELETE FROM auth_challenges WHERE expires_at < now()`)
		}
	}
}
