//go:build linux

package lite

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindToDeviceControl(iface string) func(network, address string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("SO_BINDTODEVICE(%q): %w", iface, sockErr)
		}
		return nil
	}
}
