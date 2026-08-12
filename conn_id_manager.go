package quic

import (
	"fmt"
	"slices"

	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/qerr"
	"github.com/FrankoonG/quic-go/internal/utils"
	"github.com/FrankoonG/quic-go/internal/wire"
)

type newConnID struct {
	SequenceNumber      uint64
	ConnectionID        protocol.ConnectionID
	StatelessResetToken protocol.StatelessResetToken
}

type connIDManager struct {
	queue []newConnID

	pathProbing map[pathID]newConnID // initialized lazily

	handshakeComplete         bool
	activeSequenceNumber      uint64
	peerRetirePriorTo         uint64 // exclusive lower bound mandated by the peer
	localRetiredThrough       uint64 // inclusive upper bound retired locally
	hasLocalRetiredThrough    bool
	activeConnectionID        protocol.ConnectionID
	activeStatelessResetToken *protocol.StatelessResetToken

	// We change the connection ID after sending on average
	// protocol.PacketsPerConnectionID packets. The actual value is randomized
	// hide the packet loss rate from on-path observers.
	rand                   utils.Rand
	packetsSinceLastChange uint32
	packetsPerConnectionID uint32

	addStatelessResetToken    func(protocol.StatelessResetToken)
	removeStatelessResetToken func(protocol.StatelessResetToken)
	queueControlFrame         func(wire.Frame)

	closed bool
}

func newConnIDManager(
	initialDestConnID protocol.ConnectionID,
	addStatelessResetToken func(protocol.StatelessResetToken),
	removeStatelessResetToken func(protocol.StatelessResetToken),
	queueControlFrame func(wire.Frame),
) *connIDManager {
	return &connIDManager{
		activeConnectionID:        initialDestConnID,
		addStatelessResetToken:    addStatelessResetToken,
		removeStatelessResetToken: removeStatelessResetToken,
		queueControlFrame:         queueControlFrame,
		queue:                     make([]newConnID, 0, protocol.MaxActiveConnectionIDs),
	}
}

func (h *connIDManager) AddFromPreferredAddress(connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) error {
	return h.addConnectionID(1, connID, resetToken)
}

func (h *connIDManager) Add(f *wire.NewConnectionIDFrame) error {
	if err := h.add(f); err != nil {
		return err
	}
	if h.liveConnectionIDCount() > protocol.MaxActiveConnectionIDs {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
	}
	return nil
}

func (h *connIDManager) add(f *wire.NewConnectionIDFrame) error {
	if h.activeConnectionID.Len() == 0 {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received NEW_CONNECTION_ID frame but zero-length connection IDs are in use",
		}
	}
	known, err := h.validateConnectionID(f.SequenceNumber, f.ConnectionID, f.StatelessResetToken)
	if err != nil {
		return err
	}
	// Retire Prior To is monotonic and mandatory even when the frame carrying
	// it is itself stale, reordered, or a duplicate.
	if f.RetirePriorTo != 0 && h.pathProbing != nil {
		for id, entry := range h.pathProbing {
			if entry.SequenceNumber < f.RetirePriorTo {
				h.queueControlFrame(&wire.RetireConnectionIDFrame{
					SequenceNumber: entry.SequenceNumber,
				})
				h.removeStatelessResetToken(entry.StatelessResetToken)
				delete(h.pathProbing, id)
			}
		}
	}
	// Retire elements in the queue.
	// Doesn't retire the active connection ID.
	if f.RetirePriorTo > h.peerRetirePriorTo {
		var newQueue []newConnID
		for _, entry := range h.queue {
			if entry.SequenceNumber >= f.RetirePriorTo {
				newQueue = append(newQueue, entry)
			} else {
				h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: entry.SequenceNumber})
			}
		}
		h.queue = newQueue
		h.peerRetirePriorTo = f.RetirePriorTo
	}

	locallyRetired := h.hasLocalRetiredThrough && f.SequenceNumber <= h.localRetiredThrough
	peerRetired := f.SequenceNumber < h.peerRetirePriorTo
	olderThanActive := f.SequenceNumber < h.activeSequenceNumber
	if !known && (locallyRetired || peerRetired || olderThanActive) {
		h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: f.SequenceNumber})
	} else if !known {
		if h.liveConnectionIDCount() >= protocol.MaxActiveConnectionIDs {
			return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
		}
		if err := h.addConnectionID(f.SequenceNumber, f.ConnectionID, f.StatelessResetToken); err != nil {
			return err
		}
	}

	// Retire the active connection ID, if necessary.
	if h.activeSequenceNumber < f.RetirePriorTo {
		if len(h.queue) == 0 {
			return &qerr.TransportError{
				ErrorCode:    qerr.ConnectionIDLimitError,
				ErrorMessage: "peer retired the active connection ID without providing a usable replacement",
			}
		}
		h.updateConnectionID()
	}
	return nil
}

func (h *connIDManager) liveConnectionIDCount() int {
	return 1 + len(h.queue) + len(h.pathProbing)
}

// validateConnectionID recognizes retransmissions across all live CID states.
// It also rejects reusing a live CID under another sequence number, since that
// could make path probing reuse a CID on a different network path.
func (h *connIDManager) validateConnectionID(seq uint64, connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) (bool, error) {
	validate := func(entry newConnID, tokenKnown, rejectCIDReuse bool) (bool, error) {
		if entry.SequenceNumber == seq {
			if entry.ConnectionID != connID {
				return false, fmt.Errorf("received conflicting connection IDs for sequence number %d", seq)
			}
			if tokenKnown && entry.StatelessResetToken != resetToken {
				return false, fmt.Errorf("received conflicting stateless reset tokens for sequence number %d", seq)
			}
			return true, nil
		}
		if rejectCIDReuse && entry.ConnectionID == connID {
			return false, fmt.Errorf("received connection ID %s for conflicting sequence numbers %d and %d", connID, entry.SequenceNumber, seq)
		}
		return false, nil
	}

	active := newConnID{
		SequenceNumber: h.activeSequenceNumber,
		ConnectionID:   h.activeConnectionID,
	}
	tokenKnown := h.activeStatelessResetToken != nil
	if tokenKnown {
		active.StatelessResetToken = *h.activeStatelessResetToken
	}
	// The initial destination CID is not necessarily a CID that the peer
	// issued with sequence 0, so only use it for same-sequence duplicate
	// validation. CID reuse checks apply to NEW_CONNECTION_ID entries.
	if known, err := validate(active, tokenKnown, tokenKnown); known || err != nil {
		return known, err
	}
	for _, entry := range h.queue {
		if known, err := validate(entry, true, true); known || err != nil {
			return known, err
		}
	}
	for _, entry := range h.pathProbing {
		if known, err := validate(entry, true, true); known || err != nil {
			return known, err
		}
	}
	return false, nil
}

func (h *connIDManager) addConnectionID(seq uint64, connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) error {
	// fast path: add to the end of the queue
	if len(h.queue) == 0 || h.queue[len(h.queue)-1].SequenceNumber < seq {
		h.queue = append(h.queue, newConnID{
			SequenceNumber:      seq,
			ConnectionID:        connID,
			StatelessResetToken: resetToken,
		})
		return nil
	}

	// slow path: insert in the middle
	for i, entry := range h.queue {
		if entry.SequenceNumber == seq {
			if entry.ConnectionID != connID {
				return fmt.Errorf("received conflicting connection IDs for sequence number %d", seq)
			}
			if entry.StatelessResetToken != resetToken {
				return fmt.Errorf("received conflicting stateless reset tokens for sequence number %d", seq)
			}
			return nil
		}

		// insert at the correct position to maintain sorted order
		if entry.SequenceNumber > seq {
			h.queue = slices.Insert(h.queue, i, newConnID{
				SequenceNumber:      seq,
				ConnectionID:        connID,
				StatelessResetToken: resetToken,
			})
			return nil
		}
	}
	return nil // unreachable
}

func (h *connIDManager) updateConnectionID() {
	h.assertNotClosed()
	h.queueControlFrame(&wire.RetireConnectionIDFrame{
		SequenceNumber: h.activeSequenceNumber,
	})
	if h.activeStatelessResetToken != nil {
		h.removeStatelessResetToken(*h.activeStatelessResetToken)
	}

	front := h.queue[0]
	h.queue = h.queue[1:]
	h.activeSequenceNumber = front.SequenceNumber
	h.activeConnectionID = front.ConnectionID
	h.activeStatelessResetToken = &front.StatelessResetToken
	h.packetsSinceLastChange = 0
	h.packetsPerConnectionID = protocol.PacketsPerConnectionID/2 + uint32(h.rand.Int31n(protocol.PacketsPerConnectionID))
	h.addStatelessResetToken(*h.activeStatelessResetToken)
}

func (h *connIDManager) Close() {
	h.closed = true
	if h.activeStatelessResetToken != nil {
		h.removeStatelessResetToken(*h.activeStatelessResetToken)
	}
	if h.pathProbing != nil {
		for _, entry := range h.pathProbing {
			h.removeStatelessResetToken(entry.StatelessResetToken)
		}
	}
}

// is called when the server performs a Retry
// and when the server changes the connection ID in the first Initial sent
func (h *connIDManager) ChangeInitialConnID(newConnID protocol.ConnectionID) {
	if h.activeSequenceNumber != 0 {
		panic("expected first connection ID to have sequence number 0")
	}
	h.activeConnectionID = newConnID
}

// is called when the server provides a stateless reset token in the transport parameters
func (h *connIDManager) SetStatelessResetToken(token protocol.StatelessResetToken) {
	h.assertNotClosed()
	if h.activeSequenceNumber != 0 {
		panic("expected first connection ID to have sequence number 0")
	}
	h.activeStatelessResetToken = &token
	h.addStatelessResetToken(token)
}

func (h *connIDManager) SentPacket() {
	h.packetsSinceLastChange++
}

func (h *connIDManager) shouldUpdateConnID() bool {
	if !h.handshakeComplete {
		return false
	}
	// Keep a validated path's reserved CID newer than the active CID. Automatic
	// CID rotation is optional; rotating past a reserved CID would make a later
	// path switch reuse an older sequence or force an otherwise-valid path to be
	// reprobed.
	if len(h.pathProbing) > 0 {
		return false
	}
	// initiate the first change as early as possible (after handshake completion)
	if len(h.queue) > 0 && h.activeSequenceNumber == 0 {
		return true
	}
	// For later changes, only change if
	// 1. The queue of connection IDs is filled more than 50%.
	// 2. We sent at least PacketsPerConnectionID packets
	return 2*len(h.queue) >= protocol.MaxActiveConnectionIDs &&
		h.packetsSinceLastChange >= h.packetsPerConnectionID
}

func (h *connIDManager) Get() protocol.ConnectionID {
	h.assertNotClosed()
	if h.shouldUpdateConnID() {
		h.updateConnectionID()
	}
	return h.activeConnectionID
}

func (h *connIDManager) SetHandshakeComplete() {
	h.handshakeComplete = true
}

// GetConnIDForPath retrieves a connection ID for a new path (i.e. not the active one).
// Once a connection ID is allocated for a path, it cannot be used for a different path.
// When called with the same pathID, it will return the same connection ID,
// unless the peer requested that this connection ID be retired.
func (h *connIDManager) GetConnIDForPath(id pathID) (protocol.ConnectionID, bool) {
	h.assertNotClosed()
	// if we're using zero-length connection IDs, we don't need to change the connection ID
	if h.activeConnectionID.Len() == 0 {
		return protocol.ConnectionID{}, true
	}

	if h.pathProbing == nil {
		h.pathProbing = make(map[pathID]newConnID)
	}
	entry, ok := h.pathProbing[id]
	if ok {
		return entry.ConnectionID, true
	}
	if len(h.queue) == 0 {
		return protocol.ConnectionID{}, false
	}
	front := h.queue[0]
	h.queue = h.queue[1:]
	h.pathProbing[id] = front
	h.addStatelessResetToken(front.StatelessResetToken)
	return front.ConnectionID, true
}

func (h *connIDManager) RetireConnIDForPath(pathID pathID) {
	h.assertNotClosed()
	// if we're using zero-length connection IDs, we don't need to change the connection ID
	if h.activeConnectionID.Len() == 0 {
		return
	}

	entry, ok := h.pathProbing[pathID]
	if !ok {
		return
	}
	h.retireLocallyThrough(entry.SequenceNumber)
}

func (h *connIDManager) retireLocallyThrough(sequence uint64) {
	if h.hasLocalRetiredThrough && sequence <= h.localRetiredThrough {
		return
	}
	var queue []newConnID
	for _, entry := range h.queue {
		if entry.SequenceNumber <= sequence {
			h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: entry.SequenceNumber})
			continue
		}
		queue = append(queue, entry)
	}
	h.queue = queue
	for id, entry := range h.pathProbing {
		if entry.SequenceNumber > sequence {
			continue
		}
		h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: entry.SequenceNumber})
		h.removeStatelessResetToken(entry.StatelessResetToken)
		delete(h.pathProbing, id)
	}
	h.localRetiredThrough = sequence
	h.hasLocalRetiredThrough = true
}

// PromoteConnIDForPath makes a path-scoped destination connection ID the
// active ID. It must be called on the connection run loop, immediately before
// switching the network path. The old active ID is retired, while the promoted
// ID keeps its already-registered stateless reset token.
func (h *connIDManager) PromoteConnIDForPath(pathID pathID) bool {
	h.assertNotClosed()
	if h.activeConnectionID.Len() == 0 {
		return true
	}

	entry, ok := h.pathProbing[pathID]
	if !ok {
		return false
	}
	if entry.SequenceNumber <= h.activeSequenceNumber {
		h.RetireConnIDForPath(pathID)
		return false
	}
	h.queueControlFrame(&wire.RetireConnectionIDFrame{
		SequenceNumber: h.activeSequenceNumber,
	})
	if h.activeStatelessResetToken != nil {
		h.removeStatelessResetToken(*h.activeStatelessResetToken)
	}

	delete(h.pathProbing, pathID)
	// A higher-sequence path can be selected before older concurrent probes.
	// Those older CIDs can no longer be promoted without moving the active
	// sequence backwards, so retire them and require those paths to re-probe.
	for id, probing := range h.pathProbing {
		if probing.SequenceNumber >= entry.SequenceNumber {
			continue
		}
		h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: probing.SequenceNumber})
		h.removeStatelessResetToken(probing.StatelessResetToken)
		delete(h.pathProbing, id)
	}
	var queue []newConnID
	for _, queued := range h.queue {
		if queued.SequenceNumber >= entry.SequenceNumber {
			queue = append(queue, queued)
			continue
		}
		h.queueControlFrame(&wire.RetireConnectionIDFrame{SequenceNumber: queued.SequenceNumber})
	}
	h.queue = queue
	h.activeSequenceNumber = entry.SequenceNumber
	h.activeConnectionID = entry.ConnectionID
	h.activeStatelessResetToken = &entry.StatelessResetToken
	h.packetsSinceLastChange = 0
	h.packetsPerConnectionID = protocol.PacketsPerConnectionID/2 + uint32(h.rand.Int31n(protocol.PacketsPerConnectionID))
	return true
}

func (h *connIDManager) IsActiveStatelessResetToken(token protocol.StatelessResetToken) bool {
	if h.activeStatelessResetToken != nil {
		if *h.activeStatelessResetToken == token {
			return true
		}
	}
	if h.pathProbing != nil {
		for _, entry := range h.pathProbing {
			if entry.StatelessResetToken == token {
				return true
			}
		}
	}
	return false
}

// Using the connIDManager after it has been closed can have disastrous effects:
// If the connection ID is rotated, a new entry would be inserted into the packet handler map,
// leading to a memory leak of the connection struct.
// See https://github.com/FrankoonG/quic-go/pull/4852 for more details.
func (h *connIDManager) assertNotClosed() {
	if h.closed {
		panic("connection ID manager is closed")
	}
}
