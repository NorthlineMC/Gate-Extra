//go:build !linux

package proxy

import "net"

func inspectSegmentTCP(_ net.Conn) TcpSegmentMetrics {
	return TcpSegmentMetrics{KernelSupported: false}
}
