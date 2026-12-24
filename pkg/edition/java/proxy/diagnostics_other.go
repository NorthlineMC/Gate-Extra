//go:build !linux

package proxy

import "net"

func inspectTCPInfo(_ net.Conn) *TCPKernelInfo {
	return &TCPKernelInfo{Supported: false}
}
