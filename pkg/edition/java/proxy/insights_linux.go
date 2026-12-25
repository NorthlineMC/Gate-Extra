//go:build linux

package proxy

import (
	"math"
	"net"
	"syscall"

	connectiontelemetry "go.minekube.com/gate/pkg/telemetry/connection"
	"golang.org/x/sys/unix"
)

func unwrapSyscallConn(conn net.Conn) syscall.Conn {
	for depth := 0; conn != nil && depth < 16; depth++ {
		if tc, ok := conn.(*net.TCPConn); ok {
			return tc
		}
		if sc, ok := conn.(syscall.Conn); ok {
			return sc
		}
		if u, ok := conn.(interface{ Unwrap() net.Conn }); ok {
			next := u.Unwrap()
			if next == conn {
				break
			}
			conn = next
			continue
		}
		if c, ok := conn.(interface{ Conn() net.Conn }); ok {
			next := c.Conn()
			if next == conn {
				break
			}
			conn = next
			continue
		}
		if r, ok := conn.(interface{ Raw() net.Conn }); ok {
			next := r.Raw()
			if next == conn {
				break
			}
			conn = next
			continue
		}
		if tw, ok := conn.(interface {
			TelemetryWireConn() *connectiontelemetry.TrackedConn
		}); ok {
			next := tw.TelemetryWireConn()
			if next == nil || net.Conn(next) == conn {
				break
			}
			conn = next
			continue
		}
		break
	}
	return nil
}

func inspectSegmentTCP(conn net.Conn) TcpSegmentMetrics {
	sc := unwrapSyscallConn(conn)
	if sc == nil {
		return TcpSegmentMetrics{KernelSupported: false}
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return TcpSegmentMetrics{KernelSupported: false}
	}

	var (
		info    *unix.TCPInfo
		sockErr error
		outq    int
		outqErr error
		inq     int
		inqErr  error
	)
	ctrlErr := rawConn.Control(func(fd uintptr) {
		info, sockErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		outq, outqErr = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		inq, inqErr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
	})
	if ctrlErr != nil || sockErr != nil || info == nil {
		return TcpSegmentMetrics{KernelSupported: false}
	}

	rttMs := math.Round((float64(info.Rtt)/1000.0)*10) / 10
	rttVarMs := math.Round((float64(info.Rttvar)/1000.0)*10) / 10
	retrans := int64(info.Retransmits)
	totalRetrans := int64(info.Total_retrans)
	var retransRate *float64
	if info.Segs_out > 0 {
		rate := math.Round((float64(info.Total_retrans)/float64(info.Segs_out)*100.0)*100) / 100
		retransRate = &rate
	}
	sndCwnd := int64(info.Snd_cwnd)
	sndMss := int64(info.Snd_mss)

	var sendQueue *int64
	if outqErr == nil && outq >= 0 {
		q := int64(outq)
		sendQueue = &q
	} else {
		q := int64(info.Unacked) * int64(info.Snd_mss)
		sendQueue = &q
	}

	var recvQueue *int64
	if inqErr == nil && inq >= 0 {
		q := int64(inq)
		recvQueue = &q
	}

	return TcpSegmentMetrics{
		KernelSupported:   true,
		RttMs:             &rttMs,
		RttVarMs:          &rttVarMs,
		Retransmits:       &retrans,
		TotalRetrans:      &totalRetrans,
		RetransmitRatePct: retransRate,
		SendQueueBytes:    sendQueue,
		RecvQueueBytes:    recvQueue,
		SndCwnd:           &sndCwnd,
		SndMss:            &sndMss,
	}
}
