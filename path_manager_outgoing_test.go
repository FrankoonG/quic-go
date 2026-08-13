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

func TestPathManagerOutgoingCancellationRemovesQueuedGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- path.Probe(ctx) }()
		synctest.Wait()

		pm.mx.Lock()
		require.Equal(t, []pathProbeRequest{{pathID: path.id, generation: 1}}, pm.pathsToProbe)
		pm.mx.Unlock()

		cancel()
		synctest.Wait()
		require.ErrorIs(t, <-done, context.Canceled)
		attempt, ok := pm.NextPathProbeAttempt()
		require.False(t, ok)
		require.Nil(t, attempt)
		pm.mx.Lock()
		require.Empty(t, pm.pathsToProbe)
		require.Nil(t, pm.paths[path.id].probe)
		require.Empty(t, pm.paths[path.id].pathChallenges)
		pm.mx.Unlock()
		require.NoError(t, path.Close())
	})
}

func TestPathProbeWaiterHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			func(pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
			},
			func(pathID) {},
			func() {},
		)
		path := pm.NewPath(&Transport{}, time.Second, func() {})
		firstDone := make(chan error, 1)
		go func() { firstDone <- path.Probe(context.Background()) }()
		synctest.Wait()

		ctx, cancel := context.WithCancel(context.Background())
		secondDone := make(chan error, 1)
		go func() { secondDone <- path.Probe(ctx) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		require.ErrorIs(t, <-secondDone, context.Canceled)

		pm.Close()
		synctest.Wait()
		require.ErrorIs(t, <-firstDone, ErrPathClosed)
		require.NoError(t, path.Close())
	})
}

func TestPathProbeRejectsAlreadyCanceledContext(t *testing.T) {
	pm := newPathManagerOutgoing(
		func(pathID) (protocol.ConnectionID, bool) {
			return protocol.ParseConnectionID([]byte{1, 2, 3, 4}), true
		},
		func(pathID) {},
		func() {},
	)
	path := pm.NewPath(&Transport{}, time.Second, func() {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, path.Probe(ctx), context.Canceled)
	pm.mx.Lock()
	require.Empty(t, pm.paths)
	require.Empty(t, pm.pathsToProbe)
	pm.mx.Unlock()
	require.NoError(t, path.Close())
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
		oldChallenge := attempt1.frame.Frame.(*wire.PathChallengeFrame)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: oldChallenge.Data})
		synctest.Wait()
		select {
		case err := <-done2:
			t.Fatalf("old generation response completed new probe: %v", err)
		default:
		}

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

func TestPathManagerOutgoingIgnoresDeferredValidationFromPreviousGeneration(t *testing.T) {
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
		pm.CompletePathProbe(attempt1, nil)
		challenge1 := attempt1.frame.Frame.(*wire.PathChallengeFrame)
		deferred := pm.MatchPathResponseFrame(&wire.PathResponseFrame{Data: challenge1.Data})
		require.Same(t, attempt1.probe, deferred)

		cancel1()
		synctest.Wait()
		require.ErrorIs(t, <-done1, context.Canceled)

		done2 := make(chan error, 1)
		go func() { done2 <- path.Probe(context.Background()) }()
		synctest.Wait()
		attempt2, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)
		require.NotEqual(t, attempt1.probe.generation, attempt2.probe.generation)

		pm.CompletePathValidation(deferred)
		synctest.Wait()
		select {
		case err := <-done2:
			t.Fatalf("deferred old-generation validation completed new probe: %v", err)
		default:
		}

		pm.CompletePathProbe(attempt2, nil)
		challenge2 := attempt2.frame.Frame.(*wire.PathChallengeFrame)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge2.Data})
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
		pm.mx.Lock()
		require.Nil(t, pm.paths)
		require.Empty(t, pm.pathsToProbe)
		require.Empty(t, pm.pathsToRetire)
		pm.mx.Unlock()
		require.NoError(t, path.Close())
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

func TestPathManagerOutgoingBoundsOutstandingPathProbes(t *testing.T) {
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	var sendsScheduled int
	pm := newPathManagerOutgoing(
		func(pathID) (protocol.ConnectionID, bool) { return connID, true },
		func(pathID) {},
		func() { sendsScheduled++ },
	)
	path := pm.NewPath(&Transport{}, time.Second, func() {})
	_, probe := pm.addPath(path, path.enablePath)
	pm.enqueueProbe(path, probe)

	attempts := make([]*pathProbeAttempt, 0, maxOutstandingPathProbes)
	for range maxOutstandingPathProbes {
		attempt, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)
		pm.CompletePathProbe(attempt, nil)
		attempts = append(attempts, attempt)
		pm.enqueueProbe(path, probe)
	}
	require.Equal(t, maxOutstandingPathProbes, pm.outstandingPathProbes)
	_, ok := pm.NextPathProbeAttempt()
	require.False(t, ok)

	// Releasing one packet makes exactly one queued retransmission eligible.
	attempts[0].frame.Handler.OnLost(attempts[0].frame.Frame)
	require.Equal(t, maxOutstandingPathProbes-1, pm.outstandingPathProbes)
	require.Positive(t, sendsScheduled)
	attempt, ok := pm.NextPathProbeAttempt()
	require.True(t, ok)
	pm.CompletePathProbe(attempt, nil)
	require.Equal(t, maxOutstandingPathProbes, pm.outstandingPathProbes)

	// A frame can only return its credit once.
	attempt.frame.Handler.OnAcked(attempt.frame.Frame)
	attempt.frame.Handler.OnLost(attempt.frame.Frame)
	require.Equal(t, maxOutstandingPathProbes-1, pm.outstandingPathProbes)

	// Migration starts a new credit epoch. A delayed callback from the old path
	// must not release a packet sent in the new epoch.
	pm.mx.Lock()
	pm.resetPathProbeCreditsLocked()
	pm.mx.Unlock()
	pm.enqueueProbe(path, probe)
	newAttempt, ok := pm.NextPathProbeAttempt()
	require.True(t, ok)
	pm.CompletePathProbe(newAttempt, nil)
	require.Equal(t, 1, pm.outstandingPathProbes)
	attempts[1].frame.Handler.OnAcked(attempts[1].frame.Frame)
	require.Equal(t, 1, pm.outstandingPathProbes)
	newAttempt.frame.Handler.OnLost(newAttempt.frame.Frame)
	require.Zero(t, pm.outstandingPathProbes)

	pm.Close()
}

func TestPathManagerOutgoingCoalescesRetryStormAtFullCredit(t *testing.T) {
	const retryStorm = 10_000
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	var sendsScheduled int
	pm := newPathManagerOutgoing(
		func(pathID) (protocol.ConnectionID, bool) { return connID, true },
		func(pathID) {},
		func() { sendsScheduled++ },
	)
	path := pm.NewPath(&Transport{}, time.Second, func() {})
	_, probe := pm.addPath(path, path.enablePath)

	attempts := make([]*pathProbeAttempt, maxOutstandingPathProbes)
	allChallenges := make([][8]byte, 0, 5*maxOutstandingPathProbes)
	for i := range attempts {
		pm.enqueueProbe(path, probe)
		attempt, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)
		pm.CompletePathProbe(attempt, nil)
		attempts[i] = attempt
		allChallenges = append(allChallenges, attempt.challenge)
	}
	require.Equal(t, maxOutstandingPathProbes, pm.outstandingPathProbes)
	require.Len(t, pm.paths[path.id].pathChallenges, maxOutstandingPathProbes)

	scheduledBeforeStorm := sendsScheduled
	for range retryStorm {
		pm.enqueueProbe(path, probe)
	}
	// Every retry preserves its run-loop wakeup, but they share one exact
	// path+generation queue entry while credit is exhausted.
	require.Equal(t, scheduledBeforeStorm+retryStorm, sendsScheduled)
	require.Equal(t, []pathProbeRequest{{pathID: path.id, generation: probe.generation}}, pm.pathsToProbe)
	require.Equal(t, 1, cap(pm.pathsToProbe))
	require.Len(t, pm.paths[path.id].pathChallenges, maxOutstandingPathProbes)
	attempt, ok := pm.NextPathProbeAttempt()
	require.False(t, ok)
	require.Nil(t, attempt)

	// Repeatedly return one credit and refill it. Resolved challenges remain
	// eligible for delayed responses only inside the same rolling bound.
	for i := range 4 * maxOutstandingPathProbes {
		slot := i % len(attempts)
		attempts[slot].frame.Handler.OnLost(attempts[slot].frame.Frame)
		attempt, ok := pm.NextPathProbeAttempt()
		require.True(t, ok)
		pm.CompletePathProbe(attempt, nil)
		attempts[slot] = attempt
		allChallenges = append(allChallenges, attempt.challenge)
		pm.enqueueProbe(path, probe)
		require.Len(t, pm.pathsToProbe, 1)
		require.LessOrEqual(t, len(pm.paths[path.id].pathChallenges), maxOutstandingPathProbes)
	}
	require.Equal(t, allChallenges[len(allChallenges)-maxOutstandingPathProbes:], pm.paths[path.id].pathChallenges)

	// Cancellation removes both the coalesced retry and retained history. Late
	// callbacks still return their own current-epoch credits without requeueing.
	pm.cancelProbe(path.id, probe)
	require.Empty(t, pm.pathsToProbe)
	require.Empty(t, pm.paths[path.id].pathChallenges)
	require.Nil(t, pm.paths[path.id].probe)
	scheduledAfterCancel := sendsScheduled
	for _, attempt := range attempts {
		attempt.frame.Handler.OnAcked(attempt.frame.Frame)
	}
	require.Zero(t, pm.outstandingPathProbes)
	require.Equal(t, scheduledAfterCancel, sendsScheduled)
	pm.Close()
}

func TestPathManagerOutgoingProbeQueueRejectsCoalescingKeyMutations(t *testing.T) {
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	pm := newPathManagerOutgoing(
		func(pathID) (protocol.ConnectionID, bool) { return connID, true },
		func(pathID) {},
		func() {},
	)
	path1 := pm.NewPath(&Transport{}, time.Second, func() {})
	path2 := pm.NewPath(&Transport{}, time.Second, func() {})
	_, probe1 := pm.addPath(path1, path1.enablePath)
	_, probe2 := pm.addPath(path2, path2.enablePath)

	// Inject a stale generation to model the exact-key comparison mutations:
	// path-only coalescing would suppress path1's live request, while
	// generation-only coalescing would suppress path2's live request.
	stale := pathProbeRequest{pathID: path1.id, generation: probe1.generation - 1}
	pm.pathsToProbe = append(pm.pathsToProbe, stale)
	for range 2 {
		pm.enqueueProbe(path1, probe1)
		pm.enqueueProbe(path2, probe2)
	}
	require.Equal(t, []pathProbeRequest{
		stale,
		{pathID: path1.id, generation: probe1.generation},
		{pathID: path2.id, generation: probe2.generation},
	}, pm.pathsToProbe)

	attempt1, ok := pm.NextPathProbeAttempt()
	require.True(t, ok)
	require.Equal(t, path1.id, attempt1.pathID)
	pm.CompletePathProbe(attempt1, nil)
	attempt2, ok := pm.NextPathProbeAttempt()
	require.True(t, ok)
	require.Equal(t, path2.id, attempt2.pathID)
	pm.CompletePathProbe(attempt2, nil)
	_, ok = pm.NextPathProbeAttempt()
	require.False(t, ok)

	pm.Close()
	// Old-epoch handlers must not mutate the reset credit domain.
	attempt1.frame.Handler.OnLost(attempt1.frame.Frame)
	attempt2.frame.Handler.OnAcked(attempt2.frame.Frame)
	require.Zero(t, pm.outstandingPathProbes)
}

func TestPathOutgoingChallengeHistoryRejectsUnboundedRetentionMutation(t *testing.T) {
	t.Run("oversized history", func(t *testing.T) {
		path := &pathOutgoing{pathChallenges: make([][8]byte, 2*maxOutstandingPathProbes)}
		for i := range path.pathChallenges {
			path.pathChallenges[i][0] = byte(i)
		}
		challenge := [8]byte{0xff}
		path.retainPathChallenge(challenge)

		require.Len(t, path.pathChallenges, maxOutstandingPathProbes)
		require.Equal(t, maxOutstandingPathProbes, cap(path.pathChallenges))
		for i, retained := range path.pathChallenges[:maxOutstandingPathProbes-1] {
			require.Equal(t, byte(maxOutstandingPathProbes+1+i), retained[0])
		}
		require.Equal(t, challenge, path.pathChallenges[maxOutstandingPathProbes-1])
	})
	t.Run("oversized backing array", func(t *testing.T) {
		challenges := make([][8]byte, 2, 2*maxOutstandingPathProbes)
		challenges[0][0], challenges[1][0] = 1, 2
		path := &pathOutgoing{pathChallenges: challenges}
		challenge := [8]byte{3}
		path.retainPathChallenge(challenge)

		require.Equal(t, [][8]byte{{1}, {2}, challenge}, path.pathChallenges)
		require.Equal(t, maxOutstandingPathProbes, cap(path.pathChallenges))
	})
}
