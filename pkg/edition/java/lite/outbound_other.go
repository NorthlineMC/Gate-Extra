//go:build !linux

package lite

import (
	"fmt"
	"runtime"
	"syscall"
)

func bindToDeviceControl(iface string) func(network, address string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(_, _ string, _ syscall.RawConn) error {
		return fmt.Errorf("bindInterface %q is only supported on Linux (current OS: %s)", iface, runtime.GOOS)
	}
}
