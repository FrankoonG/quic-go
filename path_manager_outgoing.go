package quic

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/quic-go/internal/ackhandler"
	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/wire"
)

var (
	// ErrPathClosed is returned when trying to switch to a path that has been closed.
	ErrPathClosed = errors.New("path closed")
	// ErrPathNotValidated is returned when trying to use a path before path probing has completed.
	ErrPathNotValidated = errors.New("path not yet validated")
	// ErrPathProbeWrite is returned when a PATH_CHALLENGE couldn't be written on
	// the candidate transport. The active connection remains usable.
	ErrPathProbeWrite = errors.New("path probe write failed")
)

// PathProbeError describes a candidate transport write failure. It matches
// ErrPathProbeWrite and unwraps to the underlying socket error.
type PathProbeError struct {
	Err error
}

func (e *PathProbeError) Error() string { return ErrPathProbeWrite.Error() + ": " + e.Err.Error() }
func (e *PathProbeError) Unwrap() error { return e.Err }
func (e *PathProbeError) Is(target error) bool {
	return target == ErrPathProbeWrite
}

var errPathDoesNotExist = errors.New("path does not exist")

const maxOutstandingPathProbes = 16

// Path is a network path.
type Path struct {
	id          pathID
	pathManager *pathManagerOutgoing
	tr          *Transport
	initialRTT  time.Duration

	enablePath func()
	validated  atomic.Bool
	abandon    chan struct{}
	probeGate  chan struct{}
	closeMu    sync.Mutex
	closed     bool
}

func (p *Path) Probe(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	select {
	case p.probeGate <- struct{}{}:
		defer func() { <-p.probeGate }()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-p.pathManager.done:
		return ErrPathClosed
	case <-p.abandon:
		return ErrPathClosed
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return ErrPathClosed
	}
	path, probe := p.pathManager.addPath(p, p.enablePath)
	if path == nil {
		p.closeMu.Unlock()
		return ErrPathClosed
	}
	p.pathManager.enqueueProbe(p, probe)
	p.closeMu.Unlock()
	defer p.pathManager.cancelProbe(p.id, probe)
	nextProbeDur := p.initialRTT
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var timerChan <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-probe.validated:
			p.validated.Store(true)
			return nil
		case <-p.pathManager.done:
			return ErrPathClosed
		case <-timerChan:
			nextProbeDur *= 2 // exponential backoff
			p.pathManager.enqueueProbe(p, probe)
		case <-probe.sent:
		case <-probe.failed:
			return probe.err
		case <-p.abandon:
			return ErrPathClosed
		}

		if timer != nil {
			timer.Stop()
		}
		timer = time.NewTimer(nextProbeDur)
		timerChan = timer.C
	}
}

// Switch switches the QUIC connection to this path.
// It immediately stops sending on the old path, and sends on this new path.
func (p *Path) Switch() error {
	request, err := p.pathManager.requestSwitch(p.id)
	if err != nil {
		switch {
		case errors.Is(err, ErrPathNotValidated):
			return err
		case errors.Is(err, errPathDoesNotExist) && !p.validated.Load():
			select {
			case <-p.abandon:
				return ErrPathClosed
			default:
				return ErrPathNotValidated
			}
		default:
			return ErrPathClosed
		}
	}
	select {
	case <-request.done:
		return request.err
	case <-p.pathManager.done:
		return ErrPathClosed
	case <-p.abandon:
		return ErrPathClosed
	}
}

// Close abandons a path.
// It is not possible to close the path that’s currently active.
// After closing, it is not possible to probe this path again.
func (p *Path) Close() error {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed {
		return nil
	}
	if err := p.pathManager.removePath(p.id); err != nil {
		return err
	}
	p.closed = true
	close(p.abandon)
	return nil
}

type pathOutgoing struct {
	pathChallenges  [][8]byte // newest challenges for the current probe generation
	connIDAllocated bool
	tr              *Transport
	isValidated     bool
	probeGeneration uint64
	probe           *pathProbeState
	enablePath      func()
}

type pathProbeState struct {
	generation uint64
	sent       chan struct{}
	failed     chan struct{}
	validated  chan struct{}
	err        error
}

type pathProbeRequest struct {
	pathID     pathID
	generation uint64
}

type pathSwitchRequest struct {
	id         pathID
	path       *pathOutgoing
	done       chan struct{}
	err        error
	processing bool
}

type pathProbeAttempt struct {
	pathID      pathID
	path        *pathOutgoing
	probe       *pathProbeState
	connID      protocol.ConnectionID
	frame       ackhandler.Frame
	transport   *Transport
	challenge   [8]byte
	creditEpoch uint64
	completed   bool
}

type pathManagerOutgoing struct {
	getConnID       func(pathID) (_ protocol.ConnectionID, ok bool)
	retireConnID    func(pathID)
	scheduleSending func()

	mx                    sync.Mutex
	activePath            pathID
	pathsToProbe          []pathProbeRequest
	pathsToRetire         []pathID
	paths                 map[pathID]*pathOutgoing
	nextPathID            pathID
	pathToSwitchTo        *pathSwitchRequest
	outstandingPathProbes int
	pathProbeCreditEpoch  uint64
	closed                bool
	done                  chan struct{}
}

// newPathManagerOutgoing creates a new pathManagerOutgoing object. This
// function must be side-effect free as it may be called multiple times for a
// single connection.
func newPathManagerOutgoing(
	getConnID func(pathID) (_ protocol.ConnectionID, ok bool),
	retireConnID func(pathID),
	scheduleSending func(),
) *pathManagerOutgoing {
	return &pathManagerOutgoing{
		activePath:           0, // at initialization time, we're guaranteed to be using the handshake path
		nextPathID:           1,
		getConnID:            getConnID,
		retireConnID:         retireConnID,
		scheduleSending:      scheduleSending,
		paths:                make(map[pathID]*pathOutgoing, 4),
		pathProbeCreditEpoch: 1,
		done:                 make(chan struct{}),
	}
}

func (pm *pathManagerOutgoing) addPath(p *Path, enablePath func()) (*pathOutgoing, *pathProbeState) {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if pm.closed {
		return nil, nil
	}

	// path might already exist, and just being re-probed
	if existingPath, ok := pm.paths[p.id]; ok {
		existingPath.isValidated = false
		existingPath.pathChallenges = nil
		existingPath.probeGeneration++
		existingPath.probe = newPathProbeState(existingPath.probeGeneration)
		pm.pathsToProbe = slices.DeleteFunc(pm.pathsToProbe, func(request pathProbeRequest) bool { return request.pathID == p.id })
		p.validated.Store(false)
		return existingPath, existingPath.probe
	}

	probe := newPathProbeState(1)
	path := &pathOutgoing{
		tr:              p.tr,
		probeGeneration: 1,
		probe:           probe,
		enablePath:      enablePath,
	}
	pm.paths[p.id] = path
	return path, probe
}

func newPathProbeState(generation uint64) *pathProbeState {
	return &pathProbeState{
		generation: generation,
		sent:       make(chan struct{}, 1),
		failed:     make(chan struct{}),
		validated:  make(chan struct{}),
	}
}

func (pm *pathManagerOutgoing) enqueueProbe(p *Path, probe *pathProbeState) {
	pm.mx.Lock()
	if pm.closed {
		pm.mx.Unlock()
		return
	}
	path, ok := pm.paths[p.id]
	if !ok || path.probe != probe || probe.err != nil {
		pm.mx.Unlock()
		return
	}
	request := pathProbeRequest{pathID: p.id, generation: probe.generation}
	if !slices.Contains(pm.pathsToProbe, request) {
		pm.pathsToProbe = append(pm.pathsToProbe, request)
	}
	scheduleSending := pm.scheduleSending
	pm.mx.Unlock()
	// A duplicate request can be the timer wakeup that makes an already queued
	// probe runnable after a transient resource shortage.
	scheduleSending()
}

func (pm *pathManagerOutgoing) removePath(id pathID) error {
	pm.mx.Lock()
	if pm.closed {
		delete(pm.paths, id)
		pm.mx.Unlock()
		return nil
	}

	if id == pm.activePath {
		pm.mx.Unlock()
		return errors.New("cannot close active path")
	}
	p, ok := pm.paths[id]
	if !ok {
		pm.mx.Unlock()
		return nil
	}
	if pm.pathToSwitchTo != nil && pm.pathToSwitchTo.id == id {
		pm.mx.Unlock()
		return errors.New("cannot close path while switching")
	}
	if p.connIDAllocated {
		pm.pathsToRetire = append(pm.pathsToRetire, id)
	}
	delete(pm.paths, id)
	scheduleSending := pm.scheduleSending
	pm.mx.Unlock()
	scheduleSending()
	return nil
}

func (pm *pathManagerOutgoing) requestSwitch(id pathID) (*pathSwitchRequest, error) {
	pm.mx.Lock()
	if pm.closed {
		pm.mx.Unlock()
		return nil, ErrPathClosed
	}
	p, ok := pm.paths[id]
	if !ok {
		pm.mx.Unlock()
		return nil, errPathDoesNotExist
	}
	if !p.isValidated {
		pm.mx.Unlock()
		return nil, ErrPathNotValidated
	}
	if pm.activePath == id && pm.pathToSwitchTo == nil {
		request := &pathSwitchRequest{id: id, path: p, done: make(chan struct{})}
		close(request.done)
		pm.mx.Unlock()
		return request, nil
	}
	if pm.pathToSwitchTo != nil {
		request := pm.pathToSwitchTo
		pm.mx.Unlock()
		if request.id == id {
			return request, nil
		}
		return nil, errors.New("another path switch is pending")
	}
	request := &pathSwitchRequest{id: id, path: p, done: make(chan struct{})}
	pm.pathToSwitchTo = request
	scheduleSending := pm.scheduleSending
	pm.mx.Unlock()
	scheduleSending()
	return request, nil
}

func (pm *pathManagerOutgoing) NewPath(t *Transport, initialRTT time.Duration, enablePath func()) *Path {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if pm.closed {
		return nil
	}

	id := pm.nextPathID
	pm.nextPathID++
	return &Path{
		pathManager: pm,
		id:          id,
		tr:          t,
		enablePath:  enablePath,
		initialRTT:  initialRTT,
		abandon:     make(chan struct{}),
		probeGate:   make(chan struct{}, 1),
	}
}

func (pm *pathManagerOutgoing) cancelProbe(id pathID, probe *pathProbeState) {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	p, ok := pm.paths[id]
	if !ok || p.probe != probe || p.isValidated {
		return
	}
	pm.pathsToProbe = slices.DeleteFunc(pm.pathsToProbe, func(request pathProbeRequest) bool {
		return request.pathID == id && request.generation == probe.generation
	})
	p.pathChallenges = nil
	p.probe = nil
}

func (pm *pathManagerOutgoing) NextPathProbeAttempt() (*pathProbeAttempt, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if pm.closed || pm.outstandingPathProbes >= maxOutstandingPathProbes {
		return nil, false
	}

	var p *pathOutgoing
	var request pathProbeRequest
	for len(pm.pathsToProbe) > 0 {
		request = pm.pathsToProbe[0]
		var ok bool
		p, ok = pm.paths[request.pathID]
		if ok && p.probe != nil && p.probe.generation == request.generation && p.probe.err == nil {
			break
		}
		// The path was abandoned or this request belongs to an older Probe call.
		pm.pathsToProbe = pm.pathsToProbe[1:]
	}
	if p == nil || p.probe == nil || p.probe.generation != request.generation {
		return nil, false
	}

	connID, ok := pm.getConnID(request.pathID)
	if !ok {
		return nil, false
	}
	p.connIDAllocated = true
	var b [8]byte
	_, _ = rand.Read(b[:])
	p.retainPathChallenge(b)

	pm.pathsToProbe = pm.pathsToProbe[1:]
	p.enablePath()
	creditEpoch := pm.pathProbeCreditEpoch
	frame := ackhandler.Frame{
		Frame:   &wire.PathChallengeFrame{Data: b},
		Handler: &pathManagerOutgoingAckHandler{pm: pm, creditEpoch: creditEpoch},
	}
	return &pathProbeAttempt{
		pathID:      request.pathID,
		path:        p,
		probe:       p.probe,
		connID:      connID,
		frame:       frame,
		transport:   p.tr,
		challenge:   b,
		creditEpoch: creditEpoch,
	}, true
}

func (p *pathOutgoing) retainPathChallenge(challenge [8]byte) {
	// ACK and loss callbacks return send credit, but a delayed PATH_RESPONSE can
	// still arrive afterwards. Keep a rolling validation window without letting
	// repeated retries retain unbounded history.
	if len(p.pathChallenges) < maxOutstandingPathProbes && cap(p.pathChallenges) <= maxOutstandingPathProbes {
		p.pathChallenges = append(p.pathChallenges, challenge)
		return
	}
	keep := min(len(p.pathChallenges), maxOutstandingPathProbes-1)
	start := len(p.pathChallenges) - keep
	if cap(p.pathChallenges) > maxOutstandingPathProbes {
		bounded := make([][8]byte, keep, maxOutstandingPathProbes)
		copy(bounded, p.pathChallenges[start:])
		p.pathChallenges = bounded
	} else {
		copy(p.pathChallenges[:keep], p.pathChallenges[start:])
		p.pathChallenges = p.pathChallenges[:keep]
	}
	p.pathChallenges = append(p.pathChallenges, challenge)
}

// CompletePathProbe reports the result of the candidate transport write. It
// deliberately doesn't fail the active QUIC connection when only the
// candidate transport is unusable.
func (pm *pathManagerOutgoing) CompletePathProbe(attempt *pathProbeAttempt, result error) {
	if attempt == nil {
		return
	}
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if attempt.completed {
		return
	}
	attempt.completed = true
	if result == nil && !pm.closed && attempt.creditEpoch == pm.pathProbeCreditEpoch {
		pm.outstandingPathProbes++
	}
	p, ok := pm.paths[attempt.pathID]
	if !ok || p != attempt.path || p.probe != attempt.probe {
		return
	}
	if result != nil {
		p.pathChallenges = slices.DeleteFunc(p.pathChallenges, func(challenge [8]byte) bool {
			return challenge == attempt.challenge
		})
		if attempt.probe.err == nil {
			attempt.probe.err = result
			pm.pathsToProbe = slices.DeleteFunc(pm.pathsToProbe, func(request pathProbeRequest) bool {
				return request.pathID == attempt.pathID && request.generation == attempt.probe.generation
			})
			close(attempt.probe.failed)
		}
		return
	}
	select {
	case attempt.probe.sent <- struct{}{}:
	default:
	}
}

func (pm *pathManagerOutgoing) HandlePathResponseFrame(f *wire.PathResponseFrame) {
	pm.CompletePathValidation(pm.MatchPathResponseFrame(f))
}

func (pm *pathManagerOutgoing) MatchPathResponseFrame(f *wire.PathResponseFrame) *pathProbeState {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	for _, p := range pm.paths {
		if !p.isValidated && p.probe != nil && slices.Contains(p.pathChallenges, f.Data) {
			return p.probe
		}
	}
	return nil
}

func (pm *pathManagerOutgoing) CompletePathValidation(probe *pathProbeState) {
	if probe == nil {
		return
	}
	pm.mx.Lock()
	defer pm.mx.Unlock()
	for _, p := range pm.paths {
		if p.probe != probe || p.isValidated {
			continue
		}
		p.isValidated = true
		p.pathChallenges = nil
		close(probe.validated)
		return
	}
}

func (pm *pathManagerOutgoing) NextPathToSwitch() (*pathSwitchRequest, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if pm.pathToSwitchTo == nil || pm.pathToSwitchTo.processing {
		return nil, false
	}
	pm.pathToSwitchTo.processing = true
	return pm.pathToSwitchTo, true
}

func (pm *pathManagerOutgoing) CompletePathSwitch(request *pathSwitchRequest, err error) {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if request == nil || pm.pathToSwitchTo != request {
		return
	}
	request.err = err
	if err == nil {
		pm.activePath = request.id
		request.path.connIDAllocated = false
		pm.resetPathProbeCreditsLocked()
	} else if errors.Is(err, ErrPathNotValidated) {
		request.path.isValidated = false
		request.path.pathChallenges = nil
	}
	pm.pathToSwitchTo = nil
	close(request.done)
}

func (pm *pathManagerOutgoing) NextPathToRetire() (pathID, bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if len(pm.pathsToRetire) == 0 {
		return invalidPathID, false
	}
	id := pm.pathsToRetire[0]
	pm.pathsToRetire = pm.pathsToRetire[1:]
	return id, true
}

// RetireNextPath processes one queued path retirement. It is only called by
// the connection run loop, serializing connIDManager access with received
// NEW_CONNECTION_ID frames.
func (pm *pathManagerOutgoing) RetireNextPath() bool {
	pm.mx.Lock()
	if pm.closed || len(pm.pathsToRetire) == 0 {
		pm.mx.Unlock()
		return false
	}
	id := pm.pathsToRetire[0]
	pm.pathsToRetire = pm.pathsToRetire[1:]
	retireConnID := pm.retireConnID
	pm.mx.Unlock()
	retireConnID(id)
	return true
}

func (pm *pathManagerOutgoing) Close() {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	if pm.closed {
		return
	}
	pm.closed = true
	pm.resetPathProbeCreditsLocked()
	pm.pathsToProbe = nil
	pm.pathsToRetire = nil
	if pm.pathToSwitchTo != nil {
		pm.pathToSwitchTo.err = ErrPathClosed
		close(pm.pathToSwitchTo.done)
		pm.pathToSwitchTo = nil
	}
	pm.paths = nil
	pm.getConnID = nil
	pm.retireConnID = nil
	pm.scheduleSending = nil
	close(pm.done)
}

func (pm *pathManagerOutgoing) resetPathProbeCreditsLocked() {
	pm.outstandingPathProbes = 0
	pm.pathProbeCreditEpoch++
	if pm.pathProbeCreditEpoch == 0 {
		pm.pathProbeCreditEpoch++
	}
}

func (pm *pathManagerOutgoing) releasePathProbeCredit(epoch uint64) {
	pm.mx.Lock()
	if pm.closed || epoch != pm.pathProbeCreditEpoch || pm.outstandingPathProbes == 0 {
		pm.mx.Unlock()
		return
	}
	pm.outstandingPathProbes--
	scheduleSending := pm.scheduleSending
	shouldSchedule := len(pm.pathsToProbe) > 0
	pm.mx.Unlock()
	if shouldSchedule {
		scheduleSending()
	}
}

type pathManagerOutgoingAckHandler struct {
	pm          *pathManagerOutgoing
	creditEpoch uint64
	once        sync.Once
}

var _ ackhandler.FrameHandler = &pathManagerOutgoingAckHandler{}

// OnAcked is called when the PATH_CHALLENGE is acked.
// This doesn't validate the path, only receiving the PATH_RESPONSE does.
func (h *pathManagerOutgoingAckHandler) OnAcked(wire.Frame) { h.release() }

func (h *pathManagerOutgoingAckHandler) OnLost(wire.Frame) { h.release() }

func (h *pathManagerOutgoingAckHandler) release() {
	h.once.Do(func() { h.pm.releasePathProbeCredit(h.creditEpoch) })
}
