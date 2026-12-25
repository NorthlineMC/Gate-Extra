package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	jconfig "go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/edition/java/proxy"
)

func newTestProxyForExtraAPI(t *testing.T, extraCfg jconfig.ExtraConfig) *proxy.Proxy {
	t.Helper()
	cfg := jconfig.DefaultConfig
	cfg.Bind = "127.0.0.1:0"
	p, err := proxy.New(proxy.Options{Config: &cfg})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	p.ListenerManager().SetInitialConfig(extraCfg)
	return p
}

func TestExtraV1Endpoints_AuthAndResponses(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	p := newTestProxyForExtraAPI(t, jconfig.ExtraConfig{
		APIAuth: &jconfig.APIAuthConfig{
			Enabled:                  true,
			Token:                    "gate-extra-secret",
			AllowLoopbackWithoutAuth: boolPtr(false),
		},
	})
	svc := NewService(p, nil)
	mux := http.NewServeMux()
	registerExtraHTTPHandlers(mux, svc)

	// Unauthenticated request to /extra/v1/insights/overview must return 401 and record security event
	unauthReq := httptest.NewRequest(http.MethodGet, "/extra/v1/insights/overview", nil)
	unauthReq.RemoteAddr = "198.51.100.77:54321"
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", unauthRec.Code)
	}

	authedReq := func(method, path string, body []byte) *httptest.ResponseRecorder {
		var r *http.Request
		if body != nil {
			r = httptest.NewRequest(method, path, bytes.NewReader(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.RemoteAddr = "198.51.100.77:54322"
		r.Header.Set("Authorization", "Bearer gate-extra-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}

	// GET /extra/v1/listeners
	if rec := authedReq(http.MethodGet, "/extra/v1/listeners", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/listeners status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET /extra/v1/insights/overview
	if rec := authedReq(http.MethodGet, "/extra/v1/insights/overview", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/insights/overview status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET /extra/v1/insights/connections
	if rec := authedReq(http.MethodGet, "/extra/v1/insights/connections", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/insights/connections status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET /extra/v1/insights/history?range=5m
	if rec := authedReq(http.MethodGet, "/extra/v1/insights/history?range=5m", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/insights/history status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET /extra/v1/health/backends
	if rec := authedReq(http.MethodGet, "/extra/v1/health/backends", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/health/backends status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET & POST /extra/v1/draining
	if rec := authedReq(http.MethodGet, "/extra/v1/draining", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/draining status=%d body=%s", rec.Code, rec.Body.String())
	}
	drainBody, _ := json.Marshal(proxy.DrainUpdateRequest{Draining: true, TimeoutSeconds: 15, Reason: "maintenance"})
	drainRec := authedReq(http.MethodPost, "/extra/v1/draining", drainBody)
	if drainRec.Code != http.StatusOK {
		t.Fatalf("POST /extra/v1/draining status=%d body=%s", drainRec.Code, drainRec.Body.String())
	}
	var drainResp proxy.DrainStateResponse
	if err := json.Unmarshal(drainRec.Body.Bytes(), &drainResp); err != nil {
		t.Fatalf("unmarshal draining response: %v", err)
	}
	if !drainResp.Draining || drainResp.Reason != "maintenance" {
		t.Fatalf("unexpected draining state: %+v", drainResp)
	}

	// POST /extra/v1/routing/benchmark validation (empty target -> 400)
	if rec := authedReq(http.MethodPost, "/extra/v1/routing/benchmark", []byte(`{}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty benchmark target, got %d", rec.Code)
	}

	// GET /extra/v1/security/events should contain the recorded api_auth_failed event
	secRec := authedReq(http.MethodGet, "/extra/v1/security/events", nil)
	if secRec.Code != http.StatusOK {
		t.Fatalf("GET /extra/v1/security/events status=%d body=%s", secRec.Code, secRec.Body.String())
	}
	var secResp proxy.SecurityEventsResponse
	if err := json.Unmarshal(secRec.Body.Bytes(), &secResp); err != nil {
		t.Fatalf("unmarshal security events: %v", err)
	}
	if secResp.BlockedTotal < 1 || len(secResp.Events) < 1 || secResp.Events[0].Type != proxy.SecurityEventAPIAuthFailed {
		t.Fatalf("expected api_auth_failed event recorded, got %+v", secResp)
	}
}
