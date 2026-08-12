package quic

import (
	"bytes"
	"testing"

	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func datagramBatchTestConn(t *testing.T) *Conn {
	t.Helper()
	conn := newServerTestConnection(t, nil, nil, false).conn
	conn.peerParams = &wire.TransportParameters{MaxDatagramFrameSize: wire.MaxDatagramSize}
	conn.currentMTUEstimate.Store(protocol.MaxPacketBufferSize)
	return conn
}

func TestConnectionSendDatagramsCopiesAndQueuesBatchAtomically(t *testing.T) {
	conn := datagramBatchTestConn(t)
	payloads := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	require.NoError(t, conn.SendDatagrams(payloads))

	payloads[0][0] = 'X'
	for _, want := range []string{"one", "two", "three"} {
		frame := conn.datagramQueue.Peek()
		require.NotNil(t, frame)
		require.Equal(t, want, string(frame.Data))
		conn.datagramQueue.Pop()
	}
	require.Nil(t, conn.datagramQueue.Peek())
}

func TestConnectionSendDatagramsRejectsWholeInvalidBatch(t *testing.T) {
	conn := datagramBatchTestConn(t)
	oversized := bytes.Repeat([]byte{'x'}, protocol.MaxPacketBufferSize+1)
	err := conn.SendDatagrams([][]byte{[]byte("valid-prefix"), oversized})
	var sizeErr *DatagramTooLargeError
	require.ErrorAs(t, err, &sizeErr)
	require.Nil(t, conn.datagramQueue.Peek())
}

func TestConnectionSendDatagramsValidatesBatchContract(t *testing.T) {
	t.Run("empty batch is a no-op", func(t *testing.T) {
		conn := newServerTestConnection(t, nil, nil, false).conn
		require.NoError(t, conn.SendDatagrams(nil))
	})
	t.Run("peer support is required", func(t *testing.T) {
		conn := newServerTestConnection(t, nil, nil, false).conn
		conn.peerParams = &wire.TransportParameters{MaxDatagramFrameSize: protocol.InvalidByteCount}
		require.ErrorContains(t, conn.SendDatagrams([][]byte{[]byte("data")}), "disabled")
		require.Nil(t, conn.datagramQueue.Peek())
	})
	t.Run("batch must fit the bounded queue", func(t *testing.T) {
		conn := datagramBatchTestConn(t)
		payloads := make([][]byte, maxDatagramSendQueueLen+1)
		for i := range payloads {
			payloads[i] = []byte{byte(i)}
		}
		require.ErrorContains(t, conn.SendDatagrams(payloads), "capacity")
		require.Nil(t, conn.datagramQueue.Peek())
	})
}
