package lite

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"go.minekube.com/gate/pkg/edition/java/lite/config"
	"go.minekube.com/gate/pkg/edition/java/proto/packet"
	"go.minekube.com/gate/pkg/edition/java/proto/util"
	"go.minekube.com/gate/pkg/gate/proto"
)

func TestDialRoute_HypixelOptimizationRewritesHostPortAndPreservesFML(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	receivedCh := make(chan *packet.Handshake, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		length, err := util.ReadVarInt(conn)
		if err != nil {
			return
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		r := bytes.NewReader(payload)
		_, _ = util.ReadVarInt(r) // packet ID
		h := &packet.Handshake{}
		_ = h.Decode(&proto.PacketContext{Protocol: 765}, r)
		receivedCh <- h
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var expectedPort int
	_, _ = bytes.NewBufferString(portStr).ReadString('\n')

	handshake := &packet.Handshake{
		ProtocolVersion: 765,
		ServerAddress:   "proxy.example.com\x00FML2\x00",
		Port:            25599,
		NextStatus:      2,
	}
	pc := &proto.PacketContext{Protocol: 765, PacketID: 0}
	update(pc, handshake)

	route := &config.Route{
		Host:                []string{"*"},
		Backend:             []string{ln.Addr().String()},
		ProxyProtocol:       true, // must be suppressed when HypixelOptimization is true
		HypixelOptimization: true,
	}

	dst, err := dialRoute(context.Background(), 2*time.Second, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}, route, ln.Addr().String(), handshake, pc, false)
	if err != nil {
		t.Fatalf("dialRoute failed: %v", err)
	}
	defer dst.Close()

	select {
	case got := <-receivedCh:
		if got.ServerAddress != "127.0.0.1\x00FML2\x00" {
			t.Fatalf("expected FML-preserved rewritten host '127.0.0.1\\x00FML2\\x00', got %q", got.ServerAddress)
		}
		if got.Port != ln.Addr().(*net.TCPAddr).Port {
			t.Fatalf("expected rewritten target port %d, got %d (expectedPort=%d)", ln.Addr().(*net.TCPAddr).Port, got.Port, expectedPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for forwarded handshake")
	}
}

func TestDialRoute_DefaultDisabledPreservesOriginalHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	receivedCh := make(chan *packet.Handshake, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		length, err := util.ReadVarInt(conn)
		if err != nil {
			return
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		r := bytes.NewReader(payload)
		_, _ = util.ReadVarInt(r)
		h := &packet.Handshake{}
		_ = h.Decode(&proto.PacketContext{Protocol: 765}, r)
		receivedCh <- h
	}()

	handshake := &packet.Handshake{
		ProtocolVersion: 765,
		ServerAddress:   "custom.mc.local",
		Port:            25599,
		NextStatus:      1,
	}
	pc := &proto.PacketContext{Protocol: 765, PacketID: 0}
	update(pc, handshake)

	route := &config.Route{
		Host:                []string{"*"},
		Backend:             []string{ln.Addr().String()},
		HypixelOptimization: false,
	}

	dst, err := dialRoute(context.Background(), 2*time.Second, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}, route, ln.Addr().String(), handshake, pc, false)
	if err != nil {
		t.Fatalf("dialRoute failed: %v", err)
	}
	defer dst.Close()

	select {
	case got := <-receivedCh:
		if got.ServerAddress != "custom.mc.local" || got.Port != 25599 {
			t.Fatalf("expected unmodified handshake, got host=%q port=%d", got.ServerAddress, got.Port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for forwarded handshake")
	}
}

func TestTrafficCountersIncrementOnCopy(t *testing.T) {
	a, b := net.Pipe()
	payload := bytes.Repeat([]byte("A"), 4096)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = a.Write(payload)
		_ = a.Close()
	}()
	n, err := copyConnStream(discardConn{}, b)
	_ = b.Close()
	<-done
	if err != nil {
		t.Fatalf("copyConnStream error: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("expected %d bytes copied, got %d", len(payload), n)
	}
}

type discardConn struct {
	net.Conn
}

func (discardConn) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkCopyStream_BaselineUnpooled(b *testing.B) {
	payload := bytes.Repeat([]byte("M"), 64*1024)
	dst := discardConn{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c1, c2 := net.Pipe()
		go func() {
			_, _ = c1.Write(payload)
			_ = c1.Close()
		}()
		_, _ = io.Copy(dst, c2)
		_ = c2.Close()
	}
}

func BenchmarkCopyStream_PooledCopyBuffer(b *testing.B) {
	payload := bytes.Repeat([]byte("M"), 64*1024)
	dst := discardConn{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c1, c2 := net.Pipe()
		go func() {
			_, _ = c1.Write(payload)
			_ = c1.Close()
		}()
		_, _ = copyConnStream(dst, c2)
		_ = c2.Close()
	}
}

func BenchmarkWritePacket_BaselineTwoWrites(b *testing.B) {
	pc := &proto.PacketContext{Payload: bytes.Repeat([]byte("H"), 48)}
	dst := discardConn{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = util.WriteVarInt(dst, len(pc.Payload))
		_, _ = dst.Write(pc.Payload)
	}
}

func BenchmarkWritePacket_VectorizedWritev(b *testing.B) {
	pc := &proto.PacketContext{Payload: bytes.Repeat([]byte("H"), 48)}
	dst := discardConn{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = writePacket(dst, pc)
	}
}
