package api

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	jconfig "go.minekube.com/gate/pkg/edition/java/config"
)

// ExtraAuthConfigProvider supplies the live Extra APIAuthConfig (hot-reloadable).
type ExtraAuthConfigProvider func() jconfig.APIAuthConfig

// ExtraAuthFailureRecorder optionally records failed auth attempts (e.g. into SecurityGuard).
type ExtraAuthFailureRecorder func(remoteAddr, detail string)

// WrapExtraAuth enforces `Authorization: Bearer <token>` on `/extra/v1/*` endpoints
// when `extra.apiAuth.enabled` is true.
//
// Security properties:
//   - Constant-time token comparison via crypto/subtle.ConstantTimeCompare.
//   - Loopback bypass (`allowLoopbackWithoutAuth`) checks the direct TCP peer
//     (`r.RemoteAddr`) only, never spoofable headers like X-Forwarded-For.
//   - Fail-closed if enabled with an empty configured token (non-loopback requests rejected).
func WrapExtraAuth(
	getConfig ExtraAuthConfigProvider,
	onFailure ExtraAuthFailureRecorder,
	next http.HandlerFunc,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if getConfig == nil {
			next(w, r)
			return
		}
		cfg := getConfig()
		if !cfg.Enabled {
			next(w, r)
			return
		}

		if cfg.EffectiveAllowLoopbackWithoutAuth() && isLoopbackRemoteAddr(r.RemoteAddr) {
			next(w, r)
			return
		}

		expected := cfg.Token
		if expected == "" {
			if onFailure != nil {
				onFailure(r.RemoteAddr, "apiAuth enabled without configured token")
			}
			writeUnauthorizedJSON(w, "api authentication token not configured")
			return
		}

		provided, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			if onFailure != nil {
				onFailure(r.RemoteAddr, "missing or malformed Authorization Bearer header")
			}
			writeUnauthorizedJSON(w, "missing or invalid Authorization Bearer header")
			return
		}

		if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			if onFailure != nil {
				onFailure(r.RemoteAddr, "invalid bearer token")
			}
			writeUnauthorizedJSON(w, "invalid bearer token")
			return
		}

		next(w, r)
	}
}

func extractBearerToken(authHeader string) (string, bool) {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 7 {
		return "", false
	}
	if !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(trimmed[7:])
	if token == "" {
		return "", false
	}
	return token, true
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeUnauthorizedJSON(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="gate-extra"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   "unauthorized",
		"message": msg,
	})
}
