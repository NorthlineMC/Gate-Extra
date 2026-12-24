package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"

	"go.minekube.com/gate/pkg/edition/java/proto/util"
)

func TestRunNetworkDiagnostics_RealTCPAndSLP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Read Handshake
				hsLen, err := util.ReadVarInt(c)
				if err != nil || hsLen <= 0 {
					return
				}
				hs := make([]byte, hsLen)
				if _, err := io.ReadFull(c, hs); err != nil {
					return
				}
				// Read Status Request
				reqLen, err := util.ReadVarInt(c)
				if err != nil || reqLen <= 0 {
					return
				}
				req := make([]byte, reqLen)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				respJSON, _ := json.Marshal(map[string]any{
					"version":     map[string]any{"name": "NeoForge 1.21.1", "protocol": 767},
					"players":     map[string]any{"max": 50, "online": 7},
					"description": map[string]any{"text": "Diagnostics Target"},
				})
				var payload bytes.Buffer
				_ = util.WriteVarInt(&payload, 0)
				_ = util.WriteVarInt(&payload, len(respJSON))
				payload.Write(respJSON)
				var pkt bytes.Buffer
				_ = util.WriteVarInt(&pkt, payload.Len())
				pkt.Write(payload.Bytes())
				_, _ = c.Write(pkt.Bytes())
			}(conn)
		}
	}()

	lm := NewListenerManager(nil)
	report := lm.RunNetworkDiagnostics(context.Background(), DiagnosticRequest{
		Target:  ln.Addr().String(),
		Samples: 3,
	})

	if report.TargetSegment.Succeeded != 3 || report.TargetSegment.Failed != 0 {
		t.Fatalf("expected 3/3 succeeded probes, got %d/%d (err=%q)", report.TargetSegment.Succeeded, report.TargetSegment.Samples, report.TargetSegment.Error)
	}
	if report.TargetSegment.ServerBrand != "NeoForge" {
		t.Fatalf("expected NeoForge brand detection, got %q", report.TargetSegment.ServerBrand)
	}
	if report.TargetSegment.SLPAvgMs == nil || report.TargetSegment.TCPAvgMs == nil {
		t.Fatalf("expected non-nil TCP & SLP RTT metrics")
	}
}
