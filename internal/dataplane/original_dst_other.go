//go:build !linux

package dataplane

import (
	"errors"
	"net"
)

func OriginalDestination(net.Conn) (*net.TCPAddr, error) {
	return nil, errors.New("SO_ORIGINAL_DST is only supported on Linux")
}
