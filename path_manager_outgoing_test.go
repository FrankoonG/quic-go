package quic

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/quic-go/internal/ackhandler"
	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/synctest"
	"github.com/FrankoonG/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func nextPathToProbe(pm *pathManagerOutgoing) (_ protocol.ConnectionID, _ ackhandler.Frame, _ *Transport, hasPath bool) {
	attempt, ok := pm.NextPathProbeAttempt()
	if !ok {
		return protocol.ConnectionID{}, ackhandler.Frame{}, nil, false
	}
	pm.CompletePathProbe(attempt, nil)
	return attempt.connID, attempt.frame, attempt.transport, true
}

func TestPathManagerOutgoingPathProbing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connIDs := []protocol.ConnectionID{
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		}
		pm := newPathManagerOutgoing(
			func(id pathID) (protocol.ConnectionID, bool) {
				connID := connIDs[0]
				connIDs = connIDs[1:]
				return connID, true
			},
			func(id pathID) { t.Fatal("didn't expect any connection ID to be retired") },
			func() {},
		)

		_, _, _, ok := nextPathToProbe(pm)
		require.False(t, ok)

		tr1 := &Transport{}
		var enabled bool
		p := pm.NewPath(tr1, time.Second, func() { enabled = true })
		require.ErrorIs(t, p.Switch(), ErrPathNotValidated)

		errChan := make(chan error, 1)
		go func() { errChan <- p.Probe(context.Background()) }()

		// wait for the path to be queued for probing
		synctest.Wait()

		require.False(t, enabled)
		connID, f, tr, ok := nextPathToProbe(pm)
		require.True(t, ok)
		require.Equal(t, tr1, tr)
		require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}), connID)
		require.IsType(t, &wire.PathChallengeFrame{}, f.Frame)
		pc := f.Frame.(*wire.PathChallengeFrame)
		require.True(t, enabled)

		_, _, _, ok = nextPathToProbe(pm)
		require.False(t, ok)

		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}

		// acking the frame doesn't complete path validation...
		f.Handler.OnAcked(f.Frame)
		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}

		require.ErrorIs(t, p.Switch(), ErrPathNotValidated)
		_, ok = pm.NextPathToSwitch()
		require.False(t, ok)

		// ... neither does receiving a random PATH_RESPONSE...
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: [8]byte{'f', 'o', 'o', 'f', 'o', 'o'}})
		f.Handler.OnAcked(f.Frame) // doesn't do anything
		f.Handler.OnLost(f.Frame)  // doesn't do anything
		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}

		// ... only receiving the corresponding PATH_RESPONSE does
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: pc.Data})

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("timeout")
		}

		// receiving it multiple times is ok
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: pc.Data})

		// now switch to the other path
		_, ok = pm.NextPathToSwitch()
		require.False(t, ok)
		switchDone := make(chan error, 1)
		go func() { switchDone <- p.Switch() }()
		synctest.Wait()
		// the active path can't be closed
		require.EqualError(t, p.Close(), "cannot close path while switching")
		request, ok := pm.NextPathToSwitch()
		require.True(t, ok)
		require.Equal(t, tr1, request.path.tr)
		select {
		case <-switchDone:
			t.Fatal("Switch returned before the connection loop committed it")
		default:
		}
		pm.CompletePathSwitch(request, nil)
		synctest.Wait()
		require.NoError(t, <-switchDone)
		require.EqualError(t, p.Close(), "cannot close active path")
	})
}

func TestPathManagerOutgoingRetiresConnectionIDAfterValidatedPathClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
		var retired []pathID
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) { return connID, true },
			func(id pathID) { retired = append(retired, id) },
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		probeDone := make(chan error, 1)
		go func() { probeDone <- path.Probe(context.Background()) }()
		synctest.Wait()
		_, frame, _, ok := nextPathToProbe(pm)
		require.True(t, ok)
		challenge := frame.Frame.(*wire.PathChallengeFrame)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
		synctest.Wait()
		require.NoError(t, <-probeDone)

		require.NoError(t, path.Close())
		require.Empty(t, retired)
		require.True(t, pm.RetireNextPath())
		require.Equal(t, []pathID{path.id}, retired)
		require.False(t, pm.RetireNextPath())
	})
}

func TestPathManagerOutgoingDoesNotRetireUnallocatedConnectionID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var retired []pathID
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) { return protocol.ConnectionID{}, false },
			func(id pathID) { retired = append(retired, id) },
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		probeCtx, cancelProbe := context.WithCancel(context.Background())
		probeDone := make(chan error, 1)
		go func() { probeDone <- path.Probe(probeCtx) }()
		synctest.Wait()
		_, _, _, ok := nextPathToProbe(pm)
		require.False(t, ok)
		cancelProbe()
		synctest.Wait()
		require.ErrorIs(t, <-probeDone, context.Canceled)
		require.NoError(t, path.Close())
		require.Empty(t, retired)
	})
}

func TestPathManagerOutgoingKeepsProbeQueuedUntilConnectionIDAvailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var connIDAvailable bool
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				if !connIDAvailable {
					return protocol.ConnectionID{}, false
				}
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		probeCtx, cancelProbe := context.WithCancel(context.Background())
		probeDone := make(chan error, 1)
		go func() { probeDone <- path.Probe(probeCtx) }()
		synctest.Wait()

		attempt, ok := pm.NextPathProbeAttempt()
		require.False(t, ok)
		require.Nil(t, attempt)
		pm.mx.Lock()
		require.Equal(t, []pathProbeRequest{{pathID: path.id, generation: 1}}, pm.pathsToProbe)
		pm.mx.Unlock()

		connIDAvailable = true
		attempt, ok = pm.NextPathProbeAttempt()
		require.True(t, ok)
		require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4}), attempt.connID)
		pm.CompletePathProbe(attempt, nil)

		cancelProbe()
		synctest.Wait()
		require.ErrorIs(t, <-probeDone, context.Canceled)
		require.NoError(t, path.Close())
	})
}

func TestPathManagerOutgoingIgnoresCompletionFromPreviousProbeGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})

		ctx1, cancel1 := context.WithCancel(context.Background())
		done1 := make(chan error, 1)
		go func() { done1 <- path.Probe(ctx1) }()
		synctest.Wait()
		attempt1, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)

		cancel1()
		synctest.Wait()
		require.ErrorIs(t, <-done1, context.Canceled)

		done2 := make(chan error, 1)
		go func() { done2 <- path.Probe(context.Background()) }()
		synctest.Wait()
		attempt2, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)
		require.NotEqual(t, attempt1.probe.generation, attempt2.probe.generation)

		oldErr := &PathProbeError{Err: errors.New("old candidate failed late")}
		pm.CompletePathProbe(attempt1, oldErr)
		synctest.Wait()
		select {
		case err := <-done2:
			t.Fatalf("old generation completed new probe: %v", err)
		default:
		}

		pm.CompletePathProbe(attempt2, nil)
		challenge := attempt2.frame.Frame.(*wire.PathChallengeFrame)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
		synctest.Wait()
		require.NoError(t, <-done2)
		require.NoError(t, path.Close())
	})
}

func TestPathManagerOutgoingDropsQueuedRetriesAfterProbeWriteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Millisecond, func() {})
		done := make(chan error, 1)
		go func() { done <- path.Probe(context.Background()) }()
		synctest.Wait()

		attempt, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)
		// Model a timer retry racing with candidate write completion.
		pm.enqueueProbe(path, attempt.probe)
		writeErr := &PathProbeError{Err: errors.New("candidate write failed")}
		pm.CompletePathProbe(attempt, writeErr)
		synctest.Wait()
		require.ErrorIs(t, <-done, writeErr)

		retry, ok := pm.NextPathProbeAttempt()
		require.False(t, ok)
		require.Nil(t, retry)
		pm.enqueueProbe(path, attempt.probe)
		retry, ok = pm.NextPathProbeAttempt()
		require.False(t, ok)
		require.Nil(t, retry)
		require.NoError(t, path.Close())
	})
}

func TestPathManagerOutgoingConcurrentCloseIsIdempotent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		probeDone := make(chan error, 1)
		go func() { probeDone <- path.Probe(context.Background()) }()
		synctest.Wait()

		const closers = 32
		results := make(chan error, closers)
		for range closers {
			go func() { results <- path.Close() }()
		}
		synctest.Wait()
		for range closers {
			require.NoError(t, <-results)
		}
		require.ErrorIs(t, <-probeDone, ErrPathClosed)
	})
}

func TestPathManagerOutgoingCloseResolvesPendingOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		probeDone := make(chan error, 1)
		go func() { probeDone <- path.Probe(context.Background()) }()
		synctest.Wait()
		_, frame, _, ok := nextPathToProbe(pm)
		require.True(t, ok)
		challenge := frame.Frame.(*wire.PathChallengeFrame)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
		synctest.Wait()
		require.NoError(t, <-probeDone)

		switchDone := make(chan error, 1)
		go func() { switchDone <- path.Switch() }()
		synctest.Wait()
		pm.Close()
		synctest.Wait()
		require.ErrorIs(t, <-switchDone, ErrPathClosed)
		require.ErrorIs(t, path.Probe(context.Background()), ErrPathClosed)
	})
}

func TestPathManagerOutgoingRetransmissions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connIDs := []protocol.ConnectionID{
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
			protocol.ParseConnectionID([]byte{2, 3, 4, 5, 6, 7, 8, 9}),
		}
		var retiredConnIDs []protocol.ConnectionID
		scheduledSending := make(chan struct{}, 20)
		pm := newPathManagerOutgoing(
			func(id pathID) (protocol.ConnectionID, bool) { return connIDs[id], true },
			func(id pathID) { retiredConnIDs = append(retiredConnIDs, connIDs[id]) },
			func() { scheduledSending <- struct{}{} },
		)

		_, _, _, ok := nextPathToProbe(pm)
		require.False(t, ok)

		tr1 := &Transport{}
		const initialRTT = 5 * time.Millisecond
		p := pm.NewPath(tr1, initialRTT, func() {})

		pathChallengeChan := make(chan [8]byte)
		done := make(chan struct{})
		defer close(done)
		go func() {
			for {
				select {
				case <-scheduledSending:
				case <-done:
					return
				}
				_, f, _, ok := nextPathToProbe(pm)
				if !ok {
					// should never happen
					pathChallengeChan <- [8]byte{}
					continue
				}
				pathChallengeChan <- f.Frame.(*wire.PathChallengeFrame).Data
			}
		}()

		errChan := make(chan error, 1)
		go func() { errChan <- p.Probe(context.Background()) }()

		start := time.Now()
		type result struct {
			pc   *[8]byte
			took time.Duration
		}
		var results []result
		for range 4 {
			select {
			case <-errChan:
				t.Fatal("probing should not have completed")
			case pc := <-pathChallengeChan:
				results = append(results, result{pc: &pc, took: time.Since(start)})
			case <-time.After(time.Second):
				t.Fatal("timeout")
			}
		}

		for i, r1 := range results {
			require.NotNil(t, r1.pc)
			if i > 0 {
				took := r1.took - results[i-1].took
				t.Log("took", took)
				require.Equal(t, took, initialRTT<<(i-1))
			}
			for j, r2 := range results {
				if i == j {
					continue
				}
				require.NotEqual(t, r1.pc, r2.pc)
			}
		}

		// receiving a PATH_RESPONSE for any of the PATH_CHALLENGES completes path validation
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: *results[2].pc})

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("probing should have completed")
		}

		// It is valid to probe again
		results = results[:0]
		ctx, cancel := context.WithCancel(context.Background())
		go func() { errChan <- p.Probe(ctx) }()

		synctest.Wait()

		for range 2 {
			select {
			case err := <-errChan:
				require.NoError(t, err)
			case pc := <-pathChallengeChan:
				results = append(results, result{pc: &pc, took: time.Since(start)})
			case <-time.After(time.Second):
				t.Fatal("should have received a path challenge")
			}
		}
		// The old validation token can't complete a new probe, but a response
		// matching this probe can.
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: *results[0].pc})
		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("re-probe should have completed")
		}
		cancel()
	})
}

func TestPathManagerOutgoingAbandonPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connIDs := []protocol.ConnectionID{
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		}
		var retiredPaths []pathID
		pm := newPathManagerOutgoing(
			func(id pathID) (protocol.ConnectionID, bool) {
				connID := connIDs[0]
				connIDs = connIDs[1:]
				return connID, true
			},
			func(id pathID) { retiredPaths = append(retiredPaths, id) },
			func() {},
		)

		// path abandoned before the PATH_CHALLENGE is sent out
		p1 := pm.NewPath(&Transport{}, time.Second, func() {})
		errChan := make(chan error, 1)
		go func() { errChan <- p1.Probe(context.Background()) }()

		// wait for the path to be queued for probing
		synctest.Wait()

		require.NoError(t, p1.Close())
		// closing the path multiple times is ok
		require.NoError(t, p1.Close())
		require.NoError(t, p1.Close())
		_, _, _, ok := nextPathToProbe(pm)
		require.False(t, ok)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, ErrPathClosed)
		default:
			t.Fatal("should have received a path closed error")
		}
		require.Empty(t, retiredPaths)

		p2 := pm.NewPath(&Transport{}, time.Second, func() {})
		go func() { errChan <- p2.Probe(context.Background()) }()

		// wait for the path to be queued for probing
		synctest.Wait()

		connID, f, _, ok := nextPathToProbe(pm)
		require.True(t, ok)
		require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}), connID)

		require.NoError(t, p2.Close())
		require.Empty(t, retiredPaths)
		require.True(t, pm.RetireNextPath())
		require.Equal(t, []pathID{p2.id}, retiredPaths)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		_, _, _, ok = nextPathToProbe(pm)
		require.False(t, ok)
		// it's not possible to switch to an abandoned path
		require.ErrorIs(t, p2.Switch(), ErrPathClosed)
	})
}
