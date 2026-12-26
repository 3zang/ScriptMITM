//go:build linux

package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const soOriginalDst = 80

func OriginalDestination(conn net.Conn) (*net.TCPAddr, error) {
	if conn == nil {
		return nil, errors.New("nil connection")
	}
	syscallConn, ok := conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("connection does not support SyscallConn")
	}
	raw, err := syscallConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		addr    unix.RawSockaddrInet4
		addrLen = uint32(unsafe.Sizeof(addr))
		callErr error
	)
	if err := raw.Control(func(fd uintptr) {
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&addr)),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			callErr = errno
		}
	}); err != nil {
		return nil, err
	}
	if callErr != nil {
		return nil, callErr
	}
	if addr.Family != unix.AF_INET {
		return nil, fmt.Errorf("unsupported original destination family: %d", addr.Family)
	}
	portBytes := (*[2]byte)(unsafe.Pointer(&addr.Port))
	port := int(binary.BigEndian.Uint16(portBytes[:]))
	ip := net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3])
	return &net.TCPAddr{IP: ip, Port: port}, nil
}
