package quic

import (
	"context"
	"errors"
	"sync"

	"github.com/FrankoonG/quic-go/internal/utils"
	"github.com/FrankoonG/quic-go/internal/utils/ringbuffer"
	"github.com/FrankoonG/quic-go/internal/wire"
)

const (
	maxDatagramSendQueueLen = 32
	maxDatagramRcvQueueLen  = 128
)

type datagramQueue struct {
	sendMx     sync.Mutex
	sendQueue  ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent       chan struct{} // used to notify Add that a datagram was dequeued
	sendClosed bool

	rcvMx    sync.Mutex
	rcvQueue [][]byte
	rcvd     chan struct{} // used to notify Receive that a new datagram was received

	closeErr  error
	closed    chan struct{}
	closeOnce sync.Once

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	h.sendMx.Lock()

	for {
		if h.sendClosed {
			err := h.closeErr
			h.sendMx.Unlock()
			return err
		}
		if h.sendQueue.Len() < maxDatagramSendQueueLen {
			h.sendQueue.PushBack(f)
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent:
		default:
		}
		h.sendMx.Unlock()
		select {
		case <-h.closed:
			return h.closeErr
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
}

// AddBatch atomically queues a bounded run of DATAGRAM frames and wakes the
// sender once. The all-or-nothing enqueue lets callers retain exact prefix
// ownership without making low-rate single DATAGRAM sends wait for a batch.
func (h *datagramQueue) AddBatch(frames []*wire.DatagramFrame) error {
	if len(frames) == 0 {
		return nil
	}
	if len(frames) > maxDatagramSendQueueLen {
		return errors.New("QUIC DATAGRAM batch exceeds send queue capacity")
	}
	h.sendMx.Lock()

	for {
		if h.sendClosed {
			err := h.closeErr
			h.sendMx.Unlock()
			return err
		}
		if h.sendQueue.Len()+len(frames) <= maxDatagramSendQueueLen {
			for _, frame := range frames {
				h.sendQueue.PushBack(frame)
			}
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain the queue so we don't loop immediately
		default:
		}
		h.sendMx.Unlock()
		select {
		case <-h.closed:
			return h.closeErr
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

func (h *datagramQueue) HasSendData() bool {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	return !h.sendQueue.Empty()
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	data := make([]byte, len(f.Data))
	copy(data, f.Data)
	var queued bool
	h.rcvMx.Lock()
	if len(h.rcvQueue) < maxDatagramRcvQueueLen {
		h.rcvQueue = append(h.rcvQueue, data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()
	if !queued && h.logger.Debug() {
		h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	for {
		h.rcvMx.Lock()
		if len(h.rcvQueue) > 0 {
			data := h.rcvQueue[0]
			h.rcvQueue = h.rcvQueue[1:]
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeOnce.Do(func() {
		h.sendMx.Lock()
		h.closeErr = e
		h.sendClosed = true
		close(h.closed)
		h.sendMx.Unlock()
	})
}
