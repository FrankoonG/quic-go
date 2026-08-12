package quic

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func batchEntry(data []byte, gsoSize uint16, ecn protocol.ECN) queueEntry {
	return queueEntry{buf: &packetBuffer{Data: data}, gsoSize: gsoSize, ecn: ecn}
}

func TestCoalesceQueueEntriesPreservesPacketBoundaries(t *testing.T) {
	entries := []queueEntry{
		batchEntry([]byte("aaaa"), 4, protocol.ECT0),
		batchEntry([]byte("bbbb"), 4, protocol.ECT0),
		batchEntry([]byte("cc"), 4, protocol.ECT0),
		batchEntry([]byte("dddd"), 4, protocol.ECT0),
		batchEntry([]byte("eeee"), 4, protocol.ECT1),
		batchEntry([]byte("plain"), 0, protocol.ECT1),
	}
	writes, ends := coalesceQueueEntries(entries)
	require.Equal(t, []int{3, 4, 5, 6}, ends)
	require.Len(t, writes, 4)
	require.Equal(t, []byte("aaaabbbbcc"), writes[0].data)
	require.Equal(t, uint16(4), writes[0].gsoSize)
	require.Equal(t, protocol.ECT0, writes[0].ecn)
	require.Equal(t, []byte("dddd"), writes[1].data)
	require.Equal(t, []byte("eeee"), writes[2].data)
	require.Equal(t, protocol.ECT1, writes[2].ecn)
	require.Equal(t, []byte("plain"), writes[3].data)
	require.Zero(t, writes[3].gsoSize)
}

func TestCoalesceQueueEntriesRespectsSuperPacketSize(t *testing.T) {
	large := make([]byte, protocol.MaxLargePacketBufferSize)
	entries := []queueEntry{
		batchEntry(large, 1024, protocol.ECT0),
		batchEntry(make([]byte, 1024), 1024, protocol.ECT0),
	}
	writes, ends := coalesceQueueEntries(entries)
	require.Equal(t, []int{1, 2}, ends)
	require.Len(t, writes, 2)
}

func TestCoalesceQueueEntriesRespectsSegmentLimit(t *testing.T) {
	entries := make([]queueEntry, maxCoalescedGSOSegments+1)
	for i := range entries {
		entries[i] = batchEntry([]byte{byte(i)}, 1, protocol.ECT0)
	}
	writes, ends := coalesceQueueEntries(entries)
	require.Equal(t, []int{maxCoalescedGSOSegments, maxCoalescedGSOSegments + 1}, ends)
	require.Len(t, writes, 2)
	require.Len(t, writes[0].data, maxCoalescedGSOSegments)
	require.Len(t, writes[1].data, 1)
}

type recordingRawBatchConn struct {
	batchWrites    [][]packetWrite
	ordinaryWrites []packetWrite
	batchCompleted int
	batchErr       error
	local          *net.UDPAddr
}

func newRecordingRawBatchConn() *recordingRawBatchConn {
	return &recordingRawBatchConn{
		batchCompleted: -1,
		local:          &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234},
	}
}

func (*recordingRawBatchConn) ReadPacket() (receivedPacket, error) {
	return receivedPacket{}, net.ErrClosed
}
func (c *recordingRawBatchConn) LocalAddr() net.Addr           { return c.local }
func (*recordingRawBatchConn) SetReadDeadline(time.Time) error { return nil }
func (*recordingRawBatchConn) Close() error                    { return nil }
func (*recordingRawBatchConn) capabilities() connCapabilities {
	return connCapabilities{GSO: true}
}

func (c *recordingRawBatchConn) WritePacket(
	payload []byte,
	_ net.Addr,
	_ []byte,
	gsoSize uint16,
	ecn protocol.ECN,
) (int, error) {
	c.ordinaryWrites = append(c.ordinaryWrites, packetWrite{
		data: append([]byte(nil), payload...), gsoSize: gsoSize, ecn: ecn,
	})
	return len(payload), nil
}

func (c *recordingRawBatchConn) WritePacketBatch(
	writes []packetWrite,
	_ net.Addr,
	_ []byte,
) (int, error) {
	copyWrites := make([]packetWrite, len(writes))
	for i := range writes {
		copyWrites[i] = packetWrite{
			data:    append([]byte(nil), writes[i].data...),
			gsoSize: writes[i].gsoSize,
			ecn:     writes[i].ecn,
		}
	}
	c.batchWrites = append(c.batchWrites, copyWrites)
	completed := c.batchCompleted
	if completed < 0 {
		completed = len(writes)
	}
	return completed, c.batchErr
}

func TestSendConnBatchCoalescesOnlyAlreadyQueuedPackets(t *testing.T) {
	raw := newRecordingRawBatchConn()
	remote := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	conn := newSendConn(raw, remote, packetInfo{}, utils.DefaultLogger)
	entries := []queueEntry{
		batchEntry([]byte("aaaa"), 4, protocol.ECT0),
		batchEntry([]byte("bbbb"), 4, protocol.ECT0),
		batchEntry([]byte("cc"), 4, protocol.ECT0),
	}
	completed, err := conn.WriteBatch(entries)
	require.NoError(t, err)
	require.Equal(t, len(entries), completed)
	require.Len(t, raw.batchWrites, 1)
	require.Len(t, raw.batchWrites[0], 1)
	require.Equal(t, []byte("aaaabbbbcc"), raw.batchWrites[0][0].data)
	require.Equal(t, uint16(4), raw.batchWrites[0][0].gsoSize)
}

func TestSendConnBatchMapsRawCompletionToSourcePrefix(t *testing.T) {
	injected := errors.New("injected suffix failure")
	raw := newRecordingRawBatchConn()
	raw.batchCompleted = 1
	raw.batchErr = injected
	conn := newSendConn(raw, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, packetInfo{}, utils.DefaultLogger)
	entries := []queueEntry{
		batchEntry([]byte("aaaa"), 4, protocol.ECT0),
		batchEntry([]byte("bbbb"), 4, protocol.ECT0),
		batchEntry([]byte("tail"), 4, protocol.ECT1),
	}
	completed, err := conn.WriteBatch(entries)
	require.ErrorIs(t, err, injected)
	require.Equal(t, 2, completed)
	require.Len(t, raw.batchWrites, 1)
	require.Len(t, raw.batchWrites[0], 2)
}

func TestSendConnBatchGSOFailureReplaysOnlyUnconfirmedSourceSuffix(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("GSO is not supported on this platform")
	}
	raw := newRecordingRawBatchConn()
	raw.batchCompleted = 0
	raw.batchErr = errGSO
	conn := newSendConn(raw, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, packetInfo{}, utils.DefaultLogger)
	entries := []queueEntry{
		batchEntry([]byte("aaaa"), 4, protocol.ECT0),
		batchEntry([]byte("bbbb"), 4, protocol.ECT0),
	}
	completed, err := conn.WriteBatch(entries)
	require.NoError(t, err)
	require.Equal(t, len(entries), completed)
	require.Len(t, raw.batchWrites, 1)
	require.Equal(t, [][]byte{[]byte("aaaa"), []byte("bbbb")}, [][]byte{
		raw.ordinaryWrites[0].data, raw.ordinaryWrites[1].data,
	})
	for _, write := range raw.ordinaryWrites {
		require.Zero(t, write.gsoSize)
	}
	require.False(t, conn.capabilities().GSO)
}

func TestSendConnBatchGSOFailureDoesNotReplayCompletedCoalescedPrefix(t *testing.T) {
	if !platformSupportsGSO {
		t.Skip("GSO is not supported on this platform")
	}
	raw := newRecordingRawBatchConn()
	raw.batchCompleted = 1
	raw.batchErr = errGSO
	conn := newSendConn(raw, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, packetInfo{}, utils.DefaultLogger)
	entries := []queueEntry{
		batchEntry([]byte("aaaa"), 4, protocol.ECT0),
		batchEntry([]byte("bbbb"), 4, protocol.ECT0),
		batchEntry([]byte("cccc"), 4, protocol.ECT1),
		batchEntry([]byte("dd"), 4, protocol.ECT1),
	}

	completed, err := conn.WriteBatch(entries)
	require.NoError(t, err)
	require.Equal(t, len(entries), completed)
	require.Len(t, raw.batchWrites, 1)
	require.Len(t, raw.batchWrites[0], 2)
	require.Equal(t, []byte("aaaabbbb"), raw.batchWrites[0][0].data)
	require.Equal(t, []byte("ccccdd"), raw.batchWrites[0][1].data)
	require.Equal(t, [][]byte{[]byte("cccc"), []byte("dd")}, [][]byte{
		raw.ordinaryWrites[0].data, raw.ordinaryWrites[1].data,
	})
	for _, write := range raw.ordinaryWrites {
		require.Zero(t, write.gsoSize)
	}
	require.False(t, conn.capabilities().GSO)
}
