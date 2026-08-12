package quic

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func getPacketWithContents(b []byte) *packetBuffer {
	buf := getPacketBuffer()
	buf.Data = buf.Data[:len(b)]
	copy(buf.Data, b)
	return buf
}

func TestSendQueueSendOnePacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		written := make(chan struct{})
		c.EXPECT().Write([]byte("foobar"), uint16(10), protocol.ECT1).Do(
			func([]byte, uint16, protocol.ECN) error { close(written); return nil },
		)

		done := make(chan struct{})
		go func() {
			q.Run()
			close(done)
		}()

		q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1)
		synctest.Wait()

		select {
		case <-written:
		default:
			t.Fatal("write should have returned")
		}

		q.Close()
		synctest.Wait()

		select {
		case <-done:
		default:
			t.Fatal("Run should have returned")
		}
	})
}

func TestSendQueueBlocking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		blockWrite := make(chan struct{})
		written := make(chan struct{}, 1)
		c.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Do(
			func([]byte, uint16, protocol.ECN) error {
				select {
				case written <- struct{}{}:
				default:
				}
				<-blockWrite
				return nil
			},
		).AnyTimes()

		done := make(chan struct{})
		go func() {
			q.Run()
			close(done)
		}()

		// +1, since one packet will be queued in the Write call
		for i := range sendQueueCapacity + 1 {
			require.False(t, q.WouldBlock())
			q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1)
			// make sure that the first packet is actually enqueued in the Write call
			if i == 0 {
				select {
				case <-written:
				case <-time.After(time.Second):
					t.Fatal("timeout")
				}
			}
		}
		require.True(t, q.WouldBlock())
		select {
		case <-q.Available():
			t.Fatal("should not be available")
		default:
		}
		require.Panics(t, func() { q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1) })

		// allow one packet to be sent
		blockWrite <- struct{}{}
		select {
		case <-written:
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
		select {
		case <-q.Available():
			require.False(t, q.WouldBlock())
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		// when calling Close, all packets are first sent out
		closed := make(chan struct{})
		go func() {
			q.Close()
			close(closed)
		}()

		synctest.Wait()

		select {
		case <-closed:
			t.Fatal("Close should have blocked")
		default:
		}

		for range sendQueueCapacity {
			blockWrite <- struct{}{}
		}
		synctest.Wait()

		select {
		case <-closed:
		default:
			t.Fatal("Close should have returned")
		}
		select {
		case <-done:
		default:
			t.Fatal("Run should have returned")
		}
	})
}

func TestSendQueueWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		c.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(assert.AnError)
		q.Send(getPacketWithContents([]byte("foobar")), 6, protocol.ECNNon)

		errChan := make(chan error, 1)
		go func() { errChan <- q.Run() }()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("Run should have returned")
		}

		// further calls to Send should not block
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			for range 2 * sendQueueCapacity {
				q.Send(getPacketWithContents([]byte("raboof")), 6, protocol.ECNNon)
			}
		}()

		synctest.Wait()

		select {
		case <-sent:
		default:
			t.Fatal("Send should have returned")
		}
	})
}

func TestSendQueueSendProbe(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	c := NewMockSendConn(mockCtrl)
	q := newSendQueue(c)

	addr := &net.UDPAddr{IP: net.IPv4(42, 42, 42, 42), Port: 42}
	c.EXPECT().WriteTo([]byte("foobar"), addr)
	q.SendProbe(getPacketWithContents([]byte("foobar")), addr)
}

type recordingBatchSendConn struct {
	mu              sync.Mutex
	writes          [][]byte
	batches         [][][]byte
	batchCompleted  int
	batchErr        error
	batchCalled     chan struct{}
	batchCalledOnce sync.Once
}

func (c *recordingBatchSendConn) Write(payload []byte, _ uint16, _ protocol.ECN) error {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), payload...))
	c.mu.Unlock()
	return nil
}

func (c *recordingBatchSendConn) WriteBatch(entries []queueEntry) (int, error) {
	batch := make([][]byte, len(entries))
	for i := range entries {
		batch[i] = append([]byte(nil), entries[i].buf.Data...)
	}
	c.mu.Lock()
	c.batches = append(c.batches, batch)
	completed, err := c.batchCompleted, c.batchErr
	c.mu.Unlock()
	c.batchCalledOnce.Do(func() { close(c.batchCalled) })
	if completed < 0 {
		completed = len(entries)
	}
	return completed, err
}

func (*recordingBatchSendConn) WriteTo([]byte, net.Addr) error        { return nil }
func (*recordingBatchSendConn) Close() error                          { return nil }
func (*recordingBatchSendConn) LocalAddr() net.Addr                   { return &net.UDPAddr{} }
func (*recordingBatchSendConn) RemoteAddr() net.Addr                  { return &net.UDPAddr{} }
func (*recordingBatchSendConn) ChangeRemoteAddr(net.Addr, packetInfo) {}
func (*recordingBatchSendConn) capabilities() connCapabilities        { return connCapabilities{} }

func newRecordingBatchSendConn() *recordingBatchSendConn {
	return &recordingBatchSendConn{batchCompleted: -1, batchCalled: make(chan struct{})}
}

func TestSendQueueBatchesAlreadyQueuedPackets(t *testing.T) {
	conn := newRecordingBatchSendConn()
	q := newSendQueue(conn)
	q.Send(getPacketWithContents([]byte("one")), 0, protocol.ECNNon)
	q.Send(getPacketWithContents([]byte("two")), 0, protocol.ECNNon)
	q.Send(getPacketWithContents([]byte("three")), 0, protocol.ECNNon)
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	select {
	case <-conn.batchCalled:
	case <-time.After(time.Second):
		t.Fatal("batch write did not run")
	}
	q.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.writes) != 0 || len(conn.batches) != 1 || len(conn.batches[0]) != 3 {
		t.Fatalf("writes=%q batches=%q", conn.writes, conn.batches)
	}
}

func TestSendQueueDoesNotDelaySinglePacketForBatch(t *testing.T) {
	conn := newRecordingBatchSendConn()
	q := newSendQueue(conn)
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	q.Send(getPacketWithContents([]byte("single")), 0, protocol.ECNNon)
	require.Eventually(t, func() bool {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		return len(conn.writes) == 1
	}, time.Second, time.Millisecond)
	q.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.batches) != 0 || string(conn.writes[0]) != "single" {
		t.Fatalf("writes=%q batches=%q", conn.writes, conn.batches)
	}
}

func TestSendQueueRejectsPartialBatchWithoutError(t *testing.T) {
	conn := newRecordingBatchSendConn()
	conn.batchCompleted = 1
	q := newSendQueue(conn)
	q.Send(getPacketWithContents([]byte("one")), 0, protocol.ECNNon)
	q.Send(getPacketWithContents([]byte("two")), 0, protocol.ECNNon)
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("Run error=%v want short write", err)
		}
	case <-time.After(time.Second):
		t.Fatal("partial batch did not stop send queue")
	}
}

func TestSendQueueReturnsBatchSuffixError(t *testing.T) {
	injected := errors.New("injected batch suffix failure")
	conn := newRecordingBatchSendConn()
	conn.batchCompleted = 1
	conn.batchErr = injected
	q := newSendQueue(conn)
	q.Send(getPacketWithContents([]byte("one")), 0, protocol.ECNNon)
	q.Send(getPacketWithContents([]byte("two")), 0, protocol.ECNNon)
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	select {
	case err := <-done:
		if !errors.Is(err, injected) {
			t.Fatalf("Run error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("batch error did not stop send queue")
	}
}
