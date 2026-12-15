package ws

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"chat-server/internal/domain"
)

func startTestWSServer(t *testing.T, hub *Hub) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := r.URL.Query().Get("uid")
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		hub.ServeWS(r.Context(), conn, userID)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dialTestWS(t *testing.T, srv *httptest.Server, userID string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "?uid=" + userID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws for %s: %v", userID, err)
	}
	t.Cleanup(func() {
		_ = conn.CloseNow()
	})
	return conn
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

type rawWSFrame struct {
	Type    string         `json:"type"`
	Ts      int64          `json:"ts"`
	Payload map[string]any `json:"payload"`
}

func readFrame(t *testing.T, conn *websocket.Conn, timeout time.Duration) rawWSFrame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("conn.Read error: %v", err)
	}
	var f rawWSFrame
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("unmarshal frame %q: %v", string(data), err)
	}
	return f
}

func TestHubBroadcastPingPongReadAckAndForceDisconnect(t *testing.T) {
	hub := NewHub(nil)
	defer hub.CloseAll()

	type ackEvent struct {
		userID string
		convID string
		seq    int64
	}
	ackCh := make(chan ackEvent, 4)
	hub.SetOnReadAck(func(_ context.Context, userID, conversationID string, lastReadSeq int64) {
		ackCh <- ackEvent{userID: userID, convID: conversationID, seq: lastReadSeq}
	})

	srv := startTestWSServer(t, hub)

	// Connect Alice with 2 tabs and Bob with 1 tab
	aliceTab1 := dialTestWS(t, srv, "alice")
	aliceTab2 := dialTestWS(t, srv, "alice")
	bobConn := dialTestWS(t, srv, "bob")

	waitForCondition(t, 2*time.Second, func() bool {
		return hub.OnlineCount() == 3 && hub.OnlineUserCount() == 2 && hub.IsUserOnline("alice") && hub.IsUserOnline("bob")
	}, "all 3 connections registered")

	// 1. SendToUser reaches both Alice tabs
	hub.SendToUser("alice", domain.WSFrame{
		Type:    "message.new",
		Payload: map[string]any{"msg_id": "m-1"},
	})
	f1 := readFrame(t, aliceTab1, 2*time.Second)
	f2 := readFrame(t, aliceTab2, 2*time.Second)
	if f1.Type != "message.new" || f1.Payload["msg_id"] != "m-1" || f1.Ts == 0 {
		t.Fatalf("aliceTab1 unexpected frame: %+v", f1)
	}
	if f2.Type != "message.new" || f2.Payload["msg_id"] != "m-1" {
		t.Fatalf("aliceTab2 unexpected frame: %+v", f2)
	}

	// 2. SendToUsers broadcasts once to deduplicated recipients
	hub.SendToUsers([]string{"alice", "bob", "bob"}, domain.WSFrame{
		Type:    "group.updated",
		Payload: map[string]any{"group_id": "g-1"},
	})
	if f := readFrame(t, aliceTab1, 2*time.Second); f.Type != "group.updated" {
		t.Fatalf("aliceTab1 expected group.updated, got %+v", f)
	}
	if f := readFrame(t, aliceTab2, 2*time.Second); f.Type != "group.updated" {
		t.Fatalf("aliceTab2 expected group.updated, got %+v", f)
	}
	if f := readFrame(t, bobConn, 2*time.Second); f.Type != "group.updated" {
		t.Fatalf("bob expected group.updated, got %+v", f)
	}

	// 3. Heartbeat: client ping -> server pong
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	err := bobConn.Write(writeCtx, websocket.MessageText, []byte(`{"type":"ping","ts":123,"payload":{}}`))
	writeCancel()
	if err != nil {
		t.Fatalf("bob write ping error: %v", err)
	}
	pong := readFrame(t, bobConn, 2*time.Second)
	if pong.Type != "pong" || pong.Ts == 0 {
		t.Fatalf("expected pong frame, got %+v", pong)
	}

	// 4. Uplink read.ack -> OnReadAck callback
	ackCtx, ackCancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = bobConn.Write(ackCtx, websocket.MessageText, []byte(`{"type":"read.ack","ts":456,"payload":{"conversation_id":"conv-99","last_read_seq":42}}`))
	ackCancel()
	if err != nil {
		t.Fatalf("bob write read.ack error: %v", err)
	}
	select {
	case ev := <-ackCh:
		if ev.userID != "bob" || ev.convID != "conv-99" || ev.seq != 42 {
			t.Fatalf("unexpected OnReadAck event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for OnReadAck callback")
	}

	// 5. DisconnectUser sends system.force_disconnect to ALL Alice tabs and closes them
	hub.DisconnectUser("alice", "user_banned", "violated policy")

	if hub.IsUserOnline("alice") {
		t.Errorf("alice should immediately be marked offline after DisconnectUser")
	}
	if hub.OnlineCount() != 1 {
		t.Errorf("OnlineCount() = %d, want 1 (only bob)", hub.OnlineCount())
	}

	for idx, conn := range []*websocket.Conn{aliceTab1, aliceTab2} {
		fd := readFrame(t, conn, 2*time.Second)
		if fd.Type != "system.force_disconnect" {
			t.Fatalf("alice tab %d expected system.force_disconnect, got %+v", idx+1, fd)
		}
		if fd.Payload["reason"] != "user_banned" || fd.Payload["detail"] != "violated policy" {
			t.Fatalf("alice tab %d unexpected force_disconnect payload: %+v", idx+1, fd.Payload)
		}
		// Next read must observe connection closure
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, err := conn.Read(ctx)
		cancel()
		if err == nil {
			t.Fatalf("alice tab %d expected closed connection after force_disconnect", idx+1)
		}
	}

	// Bob remains connected and unaffected
	hub.SendToUser("bob", domain.WSFrame{
		Type:    "message.new",
		Payload: map[string]any{"msg_id": "m-still-alive"},
	})
	if f := readFrame(t, bobConn, 2*time.Second); f.Payload["msg_id"] != "m-still-alive" {
		t.Fatalf("bob should still receive messages, got %+v", f)
	}

	// 6. CloseAll gracefully disconnects Bob with StatusGoingAway
	bobClosed := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, err := bobConn.Read(ctx)
		bobClosed <- err
	}()
	hub.CloseAll()
	if hub.OnlineCount() != 0 {
		t.Errorf("OnlineCount() after CloseAll = %d, want 0", hub.OnlineCount())
	}
	select {
	case err := <-bobClosed:
		if err == nil {
			t.Fatalf("expected bob connection closed after CloseAll")
		}
		if code := websocket.CloseStatus(err); code != websocket.StatusGoingAway {
			t.Errorf("bob close status = %v, want StatusGoingAway", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for bob close after CloseAll")
	}
}

func TestHubReadTimeoutAutoDisconnect(t *testing.T) {
	hub := NewHub(nil)
	hub.SetReadTimeout(120 * time.Millisecond)
	defer hub.CloseAll()

	srv := startTestWSServer(t, hub)
	conn := dialTestWS(t, srv, "idle-user")

	waitForCondition(t, 2*time.Second, func() bool {
		return hub.IsUserOnline("idle-user")
	}, "idle-user connected")

	// Do not send any ping/frames -> server should disconnect after ~120ms
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if err == nil {
		t.Fatalf("expected idle connection to be closed by read timeout")
	}

	waitForCondition(t, 2*time.Second, func() bool {
		return !hub.IsUserOnline("idle-user") && hub.OnlineCount() == 0
	}, "idle-user unregistered after timeout")
}

func TestHubSlowConsumerDoesNotBlockBroadcast(t *testing.T) {
	hub := NewHub(nil)
	defer hub.CloseAll()

	srv := startTestWSServer(t, hub)
	_ = dialTestWS(t, srv, "slow-user") // Intentionally never reads

	waitForCondition(t, 2*time.Second, func() bool {
		return hub.IsUserOnline("slow-user")
	}, "slow-user connected")

	// Burst large payloads well beyond sendCh capacity (128) + TCP buffer
	bigPayload := strings.Repeat("x", 16*1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 600; i++ {
			hub.SendToUser("slow-user", domain.WSFrame{
				Type:    "message.new",
				Payload: map[string]any{"i": i, "pad": bigPayload},
			})
		}
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("SendToUser blocked on slow consumer")
	}

	waitForCondition(t, 3*time.Second, func() bool {
		return !hub.IsUserOnline("slow-user")
	}, "slow-user evicted when send queue saturated")
}
