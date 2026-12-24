package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	jconfig "go.minekube.com/gate/pkg/edition/java/config"
	"go.minekube.com/gate/pkg/gate/config"
	"go.minekube.com/gate/pkg/internal/api"
	pb "go.minekube.com/gate/pkg/internal/api/gen/minekube/gate/v1"
)

func reserveLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestApplyConfigLiveReloadsExtraListenersInClassicModeAndExposesSnapshot(t *testing.T) {
	cfg := config.DefaultConfig
	cfg.Config.Bind = reserveLocalAddr(t)
	cfg.Config.Lite.Enabled = false // Classic mode! Extra listeners still live-reload!

	g, err := New(Options{Config: &cfg})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, g.Java().ListenerManager().Start(ctx, cfg.Config.Bind))
	defer g.Java().ListenerManager().Stop()

	handler := NewConfigHandler(g, "")
	cur, err := handler.GetConfig(ctx, &pb.GetConfigRequest{})
	require.NoError(t, err)

	port1 := reserveLocalAddr(t)
	port2 := reserveLocalAddr(t)

	patchJSON := fmt.Sprintf(`{
		"extra": {
			"listeners": [
				{
					"id": "line-1",
					"name": "Survival",
					"enabled": true,
					"listen": %q,
					"hosts": ["survival.example.test"],
					"backend": ["127.0.0.1:25571"]
				},
				{
					"id": "line-2",
					"name": "Creative",
					"enabled": true,
					"listen": %q,
					"hosts": ["*"],
					"backend": ["127.0.0.1:25572"]
				}
			]
		}
	}`, port1, port2)

	applied, err := handler.ApplyConfig(ctx, &pb.ApplyConfigRequest{
		Input:   &pb.ApplyConfigRequest_MergePatch{MergePatch: patchJSON},
		IfMatch: cur.Version,
	})
	require.NoError(t, err)
	require.NotEqual(t, cur.Version, applied.Version)

	// Verify GET /extra/v1/listeners HTTP endpoint returns real runtime state.
	svc := api.NewService(g.Java(), handler)
	req := httptest.NewRequest(http.MethodGet, "/extra/v1/listeners", nil)
	rec := httptest.NewRecorder()
	svc.ServeExtraListenersHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var snap jconfig.ExtraListenersSnapshot
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &snap))
	require.Equal(t, "gate_extra", snap.Engine)
	require.True(t, snap.HotReloadSupported)
	require.Len(t, snap.Listeners, 2)
	require.ElementsMatch(t, []string{port1, port2}, snap.LastReload.Started)

	// Verify restart-required changes are still rejected.
	_, err = handler.ApplyConfig(ctx, &pb.ApplyConfigRequest{
		Input:   &pb.ApplyConfigRequest_MergePatch{MergePatch: `{"config":{"bind":"127.0.0.1:25599"}}`},
		IfMatch: applied.Version,
	})
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
}
