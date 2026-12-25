package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	jconfig "go.minekube.com/gate/pkg/edition/java/config"
)

func TestWrapExtraAuth_DisabledAllowsAll(t *testing.T) {
	called := false
	handler := WrapExtraAuth(
		func() jconfig.APIAuthConfig { return jconfig.APIAuthConfig{Enabled: false} },
		nil,
		func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		},
	)

	req := httptest.NewRequest(http.MethodGet, "/extra/v1/listeners", nil)
	req.RemoteAddr = "203.0.113.5:55555"
	rec := httptest.NewRecorder()
	handler(rec, req)

	if !called || rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when auth disabled, got code=%d called=%v", rec.Code, called)
	}
}

func TestWrapExtraAuth_EnforcesBearerAndLoopbackPolicy(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	failures := 0

	cfg := jconfig.APIAuthConfig{
		Enabled:                  true,
		Token:                    "super-secret-token-123",
		AllowLoopbackWithoutAuth: boolPtr(true),
	}
	handler := WrapExtraAuth(
		func() jconfig.APIAuthConfig { return cfg },
		func(remoteAddr, detail string) { failures++ },
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) },
	)

	// 1. Loopback allowed without token when AllowLoopbackWithoutAuth=true
	reqLoop := httptest.NewRequest(http.MethodGet, "/extra/v1/insights/overview", nil)
	reqLoop.RemoteAddr = "127.0.0.1:45678"
	recLoop := httptest.NewRecorder()
	handler(recLoop, reqLoop)
	if recLoop.Code != http.StatusOK {
		t.Fatalf("expected 200 for loopback bypass, got %d", recLoop.Code)
	}

	// 2. Non-loopback without token -> 401
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/extra/v1/insights/overview", nil)
	reqNoAuth.RemoteAddr = "198.51.100.10:45678"
	reqNoAuth.Header.Set("X-Forwarded-For", "127.0.0.1") // must NOT bypass loopback check!
	recNoAuth := httptest.NewRecorder()
	handler(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-loopback without token, got %d", recNoAuth.Code)
	}

	// 3. Non-loopback with wrong token -> 401
	reqBad := httptest.NewRequest(http.MethodGet, "/extra/v1/insights/overview", nil)
	reqBad.RemoteAddr = "198.51.100.10:45678"
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	recBad := httptest.NewRecorder()
	handler(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", recBad.Code)
	}

	// 4. Non-loopback with valid Bearer token -> 200
	reqGood := httptest.NewRequest(http.MethodGet, "/extra/v1/insights/overview", nil)
	reqGood.RemoteAddr = "198.51.100.10:45678"
	reqGood.Header.Set("Authorization", "Bearer super-secret-token-123")
	recGood := httptest.NewRecorder()
	handler(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid Bearer token, got %d", recGood.Code)
	}

	// 5. Loopback denied when AllowLoopbackWithoutAuth=false
	cfg.AllowLoopbackWithoutAuth = boolPtr(false)
	reqLoopDenied := httptest.NewRequest(http.MethodGet, "/extra/v1/insights/overview", nil)
	reqLoopDenied.RemoteAddr = "[::1]:45678"
	recLoopDenied := httptest.NewRecorder()
	handler(recLoopDenied, reqLoopDenied)
	if recLoopDenied.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for loopback when AllowLoopbackWithoutAuth=false, got %d", recLoopDenied.Code)
	}

	if failures != 3 {
		t.Fatalf("expected 3 auth failures recorded, got %d", failures)
	}
}
