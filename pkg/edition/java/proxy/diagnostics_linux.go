//go:build linux

package proxy

import (
	"math"
	"net"

	"golang.org/x/sys/unix"
)

func inspectTCPInfo(conn net.Conn) *TCPKernelInfo {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return &TCPKernelInfo{Supported: false}
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return &TCPKernelInfo{Supported: false}
	}

	var (
		info     *unix.TCPInfo
		sockErr  error
		outq     int
		outqErr  error
	)
	ctrlErr := rawConn.Control(func(fd uintptr) {
		info, sockErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		outq, outqErr = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
	})
	if ctrlErr != nil || sockErr != nil || info == nil {
		return &TCPKernelInfo{Supported: false}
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

	return &TCPKernelInfo{
		Supported:         true,
		KernelRttMs:       &rttMs,
		KernelRttVarMs:    &rttVarMs,
		Retransmits:       &retrans,
		TotalRetrans:      &totalRetrans,
		RetransmitRatePct: retransRate,
		SndCwnd:           &sndCwnd,
		SndMss:            &sndMss,
		SendQueueBytes:    sendQueue,
	}
}
