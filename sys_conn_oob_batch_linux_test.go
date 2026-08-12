//go:build linux

package quic

import (
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

func TestSysConnWritePacketBatchLoopback(t *testing.T) {
	tests := []struct {
		name    string
		network string
		ip      net.IP
	}{
		{name: "IPv4", network: "udp4", ip: net.IPv4(127, 0, 0, 1)},
		{name: "IPv6", network: "udp6", ip: net.IPv6loopback},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			receiver, err := net.ListenUDP(test.network, &net.UDPAddr{IP: test.ip})
			if err != nil && test.network == "udp6" {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			require.NoError(t, err)
			defer receiver.Close()

			sender, err := net.ListenUDP(test.network, &net.UDPAddr{IP: test.ip})
			require.NoError(t, err)
			defer sender.Close()
			conn, err := newConn(sender, true)
			require.NoError(t, err)

			payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
			writes := make([]packetWrite, len(payloads))
			for i := range payloads {
				writes[i] = packetWrite{data: payloads[i], ecn: protocol.ECNUnsupported}
			}
			completed, err := conn.WritePacketBatch(writes, receiver.LocalAddr(), nil)
			require.NoError(t, err)
			require.Equal(t, len(writes), completed)

			require.NoError(t, receiver.SetReadDeadline(time.Now().Add(time.Second)))
			for _, want := range payloads {
				buffer := make([]byte, 64)
				n, _, err := receiver.ReadFromUDP(buffer)
				require.NoError(t, err)
				require.Equal(t, want, buffer[:n])
			}
		})
	}
}
