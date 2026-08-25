package quic

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/quic-go/internal/mocks"
	mockackhandler "github.com/FrankoonG/quic-go/internal/mocks/ackhandler"
	"github.com/FrankoonG/quic-go/internal/monotime"
	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func configureDatagramCapacity(
	conn *Conn,
	mtu, maxDatagramFrameSize protocol.ByteCount,
	ready bool,
) {
	configureDatagramCapacityWithPeerUDPLimit(conn, mtu, maxDatagramFrameSize, 0, ready)
}

func configureDatagramCapacityWithPeerUDPLimit(
	conn *Conn,
	mtu, maxDatagramFrameSize, maxUDPPayloadSize protocol.ByteCount,
	ready bool,
) {
	conn.setPeerTransportParameters(&wire.TransportParameters{
		MaxDatagramFrameSize: maxDatagramFrameSize,
		MaxUDPPayloadSize:    maxUDPPayloadSize,
	})
	conn.datagramSendStateMutex.Lock()
	conn.currentMTUEstimate.Store(uint32(mtu))
	conn.datagram1RTTReady = ready
	conn.datagramSendStateMutex.Unlock()
}

func TestConnectionDatagramGuaranteedBoundarySerializesForEveryShortHeaderShape(t *testing.T) {
	const mtu protocol.ByteCount = 1280
	for _, version := range []protocol.Version{protocol.Version1, protocol.Version2} {
		for _, connIDLen := range []int{0, 1, protocol.MaxConnIDLen} {
			for _, pnLen := range []protocol.PacketNumberLen{
				protocol.PacketNumberLen1,
				protocol.PacketNumberLen2,
				protocol.PacketNumberLen3,
				protocol.PacketNumberLen4,
			} {
				t.Run(fmt.Sprintf("version_%s_cid_%d_pn_%d", version, connIDLen, pnLen), func(t *testing.T) {
					mockCtrl := gomock.NewController(t)
					tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
					cid := protocol.ParseConnectionID(bytes.Repeat([]byte{0x42}, connIDLen))
					tp.packer.getDestConnID = func() protocol.ConnectionID { return cid }

					conn := newServerTestConnection(t, nil, nil, false).conn
					conn.version = version
					conn.datagramQueue = tp.datagramQueue
					configureDatagramCapacity(conn, mtu, wire.MaxDatagramSize, true)
					boundary := int(conn.MaxDatagramPayloadSize())
					require.Positive(t, boundary)

					frame := &wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, boundary)}
					serializedLen := wire.ShortHeaderLen(cid, pnLen) + frame.Length(conn.version) + 16
					headroom := mtu - serializedLen
					wantHeadroom := protocol.ByteCount(protocol.MaxConnIDLen-connIDLen) +
						protocol.ByteCount(protocol.PacketNumberLen4-pnLen)
					require.Equal(t, wantHeadroom, headroom)
					require.LessOrEqual(t, serializedLen, mtu)

					require.NoError(t, conn.SendDatagram(frame.Data))
					pn := protocol.PacketNumber(0x42)
					tp.framer.EXPECT().HasData()
					tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
					tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(pn, pnLen)
					tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(pn)
					tp.sealingManager.EXPECT().Get1RTTSealer().Return(newCapacityTestSealer(mockCtrl), nil)

					buffer := getPacketBuffer()
					packet, err := tp.packer.AppendPacket(buffer, mtu, monotime.Now(), conn.version)
					require.NoError(t, err)
					require.Equal(t, serializedLen, buffer.Len())
					require.Len(t, packet.Frames, 1)
					require.Nil(t, conn.datagramQueue.Peek())
					buffer.Release()

					err = conn.SendDatagram(make([]byte, boundary+1))
					var sizeErr *DatagramTooLargeError
					require.ErrorAs(t, err, &sizeErr)
					require.Equal(t, int64(boundary), sizeErr.MaxDatagramPayloadSize)
					require.Nil(t, conn.datagramQueue.Peek())
				})
			}
		}
	}
}

func newCapacityTestSealer(mockCtrl *gomock.Controller) *mocks.MockShortHeaderSealer {
	const overhead = 16
	sealer := mocks.NewMockShortHeaderSealer(mockCtrl)
	sealer.EXPECT().KeyPhase().Return(protocol.KeyPhaseOne).AnyTimes()
	sealer.EXPECT().Overhead().Return(overhead).AnyTimes()
	sealer.EXPECT().EncryptHeader(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	sealer.EXPECT().Seal(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ []byte, src []byte, _ protocol.PacketNumber, _ []byte) []byte {
			return append(src, bytes.Repeat([]byte{'s'}, overhead)...)
		},
	).AnyTimes()
	return sealer
}

func TestConnectionDatagramGuaranteedBoundaryHonorsPeerFrameLimit(t *testing.T) {
	const (
		mtu            protocol.ByteCount = 1280
		peerFrameLimit protocol.ByteCount = 800
	)
	conn := newServerTestConnection(t, nil, nil, false).conn
	configureDatagramCapacity(conn, mtu, peerFrameLimit, true)
	boundary := int(conn.MaxDatagramPayloadSize())
	frame := &wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, boundary)}
	require.Equal(t, peerFrameLimit, frame.Length(conn.version))
	require.NoError(t, conn.SendDatagram(frame.Data))
	conn.datagramQueue.Pop()

	err := conn.SendDatagram(make([]byte, boundary+1))
	var sizeErr *DatagramTooLargeError
	require.ErrorAs(t, err, &sizeErr)
	require.Equal(t, int64(boundary), sizeErr.MaxDatagramPayloadSize)
}

func TestConnectionDatagramGuaranteedBoundaryHonorsPeerUDPPayloadLimit(t *testing.T) {
	const (
		pathMTU      protocol.ByteCount = 1452
		peerUDPLimit protocol.ByteCount = 1200
	)
	conn := newClientTestConnection(
		t,
		nil,
		&Config{InitialPacketSize: uint16(pathMTU), DisablePathMTUDiscovery: true},
		false,
		connectionOptHandshakeConfirmed(),
	).conn
	configureDatagramCapacityWithPeerUDPLimit(
		conn,
		pathMTU,
		wire.MaxDatagramSize,
		peerUDPLimit,
		true,
	)

	want, fits := maxDatagramPayloadSize(peerUDPLimit, wire.MaxDatagramSize, conn.version)
	require.True(t, fits)
	require.Equal(t, int64(want), conn.MaxDatagramPayloadSize())
	require.NoError(t, conn.SendDatagram(make([]byte, want)))
	conn.datagramQueue.Pop()
	require.NoError(t, conn.SendDatagrams([][]byte{
		make([]byte, want),
		make([]byte, want),
	}))
	conn.datagramQueue.Pop()
	conn.datagramQueue.Pop()

	err := conn.SendDatagram(make([]byte, want+1))
	var sizeErr *DatagramTooLargeError
	require.ErrorAs(t, err, &sizeErr)
	require.Equal(t, int64(want), sizeErr.MaxDatagramPayloadSize)
	err = conn.SendDatagrams([][]byte{
		make([]byte, want),
		make([]byte, want+1),
	})
	require.ErrorAs(t, err, &sizeErr)
	require.Equal(t, int64(want), sizeErr.MaxDatagramPayloadSize)
	require.Nil(t, conn.datagramQueue.Peek())
}

func TestConnectionDatagramPeerUDPPayloadBoundarySerializesWithinLimit(t *testing.T) {
	const (
		pathMTU      protocol.ByteCount = 1452
		peerUDPLimit protocol.ByteCount = 1200
	)
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	conn := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed()).conn
	conn.datagramQueue = tp.datagramQueue
	configureDatagramCapacityWithPeerUDPLimit(
		conn,
		pathMTU,
		wire.MaxDatagramSize,
		peerUDPLimit,
		true,
	)
	boundary := int(conn.MaxDatagramPayloadSize())
	require.Positive(t, boundary)
	require.NoError(t, conn.SendDatagram(make([]byte, boundary)))

	const pn = protocol.PacketNumber(0x42)
	tp.framer.EXPECT().HasData()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(pn, protocol.PacketNumberLen4)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(pn)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newCapacityTestSealer(mockCtrl), nil)

	buffer := getPacketBuffer()
	packet, err := tp.packer.AppendPacket(buffer, peerUDPLimit, monotime.Now(), conn.version)
	require.NoError(t, err)
	require.NotEmpty(t, packet.Frames)
	require.LessOrEqual(t, protocol.ByteCount(buffer.Len()), peerUDPLimit)
	require.Nil(t, conn.datagramQueue.Peek())
	buffer.Release()
}

func TestConnectionDatagramPeerUDPLimitCapsInitialPacketSize(t *testing.T) {
	const (
		initialPacketSize protocol.ByteCount = 1452
		peerUDPLimit      protocol.ByteCount = 1200
	)
	conn := newClientTestConnection(
		t,
		nil,
		&Config{InitialPacketSize: uint16(initialPacketSize), DisablePathMTUDiscovery: true},
		false,
	).conn
	conn.setPeerTransportParameters(&wire.TransportParameters{
		MaxDatagramFrameSize: wire.MaxDatagramSize,
		MaxUDPPayloadSize:    peerUDPLimit,
	})

	require.ErrorIs(t, conn.SendDatagram([]byte("before handshake")), errDatagram1RTTNotReady)
	require.NoError(t, conn.handleHandshakeComplete(monotime.Now()))
	require.False(t, conn.handshakeConfirmed, "HANDSHAKE_DONE must not be required")
	require.Equal(t, uint32(peerUDPLimit), conn.currentMTUEstimate.Load())
	require.Equal(t, peerUDPLimit, conn.maxPacketSize())
	require.NoError(t, conn.SendDatagram([]byte("after handshake")))
	conn.datagramQueue.Pop()
}

func TestConnectionSendDatagramsUsesGuaranteedBoundary(t *testing.T) {
	const mtu protocol.ByteCount = 1280

	t.Run("boundary batch queues", func(t *testing.T) {
		conn := newServerTestConnection(t, nil, nil, false).conn
		configureDatagramCapacity(conn, mtu, wire.MaxDatagramSize, true)
		boundary := int(conn.MaxDatagramPayloadSize())

		require.NoError(t, conn.SendDatagrams([][]byte{
			make([]byte, boundary),
			make([]byte, boundary),
		}))
		for range 2 {
			frame := conn.datagramQueue.Peek()
			require.NotNil(t, frame)
			require.Len(t, frame.Data, boundary)
			conn.datagramQueue.Pop()
		}
		require.Nil(t, conn.datagramQueue.Peek())
	})

	t.Run("boundary plus one rejects atomically", func(t *testing.T) {
		conn := newServerTestConnection(t, nil, nil, false).conn
		configureDatagramCapacity(conn, mtu, wire.MaxDatagramSize, true)
		boundary := int(conn.MaxDatagramPayloadSize())

		err := conn.SendDatagrams([][]byte{
			make([]byte, boundary),
			make([]byte, boundary+1),
		})
		var sizeErr *DatagramTooLargeError
		require.ErrorAs(t, err, &sizeErr)
		require.Equal(t, int64(boundary), sizeErr.MaxDatagramPayloadSize)
		require.Nil(t, conn.datagramQueue.Peek())
	})
}

func TestConnectionMaxDatagramPayloadSizeGuardsUnderflow(t *testing.T) {
	conn := newServerTestConnection(t, nil, nil, false).conn
	const worstCasePacketOverhead protocol.ByteCount = 1 + protocol.MaxConnIDLen + 4 + 16
	for _, mtu := range []protocol.ByteCount{0, 1, worstCasePacketOverhead, worstCasePacketOverhead + 1} {
		configureDatagramCapacity(conn, mtu, wire.MaxDatagramSize, true)
		require.Zero(t, conn.MaxDatagramPayloadSize())
		err := conn.SendDatagram([]byte{0})
		var sizeErr *DatagramTooLargeError
		require.ErrorAs(t, err, &sizeErr)
		require.Zero(t, sizeErr.MaxDatagramPayloadSize)
		require.Nil(t, conn.datagramQueue.Peek())
	}

	configureDatagramCapacity(conn, worstCasePacketOverhead+2, wire.MaxDatagramSize, true)
	// A zero result means that no positive payload fits. It does not claim that
	// an empty DATAGRAM is inadmissible.
	require.Zero(t, conn.MaxDatagramPayloadSize())
	require.NoError(t, conn.SendDatagram(nil))
	conn.datagramQueue.Pop()
}

func TestConnectionDatagramSendingFailsClosedDuring0RTT(t *testing.T) {
	conn := newClientTestConnection(t, nil, nil, true).conn
	configureDatagramCapacity(conn, 1280, wire.MaxDatagramSize, false)

	require.Zero(t, conn.MaxDatagramPayloadSize())
	require.ErrorIs(t, conn.SendDatagram(nil), errDatagram1RTTNotReady)
	require.ErrorIs(t, conn.SendDatagrams([][]byte{{0}}), errDatagram1RTTNotReady)
	require.Nil(t, conn.datagramQueue.Peek())

	conn.datagramSendStateMutex.Lock()
	conn.datagram1RTTReady = true
	conn.datagramSendStateMutex.Unlock()
	require.Positive(t, conn.MaxDatagramPayloadSize())
}

func TestConnectionMaxDatagramPayloadSizeReturnsZeroAfterQueueClose(t *testing.T) {
	conn := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed()).conn
	configureDatagramCapacityWithPeerUDPLimit(conn, 1452, wire.MaxDatagramSize, 1452, true)
	require.Positive(t, conn.MaxDatagramPayloadSize())

	closeErr := errors.New("datagram admission closed")
	conn.datagramQueue.CloseWithError(closeErr)

	require.Zero(t, conn.MaxDatagramPayloadSize())
	require.ErrorIs(t, conn.SendDatagram([]byte{1}), closeErr)
	require.ErrorIs(t, conn.SendDatagrams([][]byte{{1}, {2}}), closeErr)
	require.Zero(t, conn.MaxDatagramPayloadSize())
}

func TestConnectionDatagramPayloadSizeTracksPMTUACK(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sentPacketHandler := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	cryptoSetup := mocks.NewMockCryptoSetup(mockCtrl)
	conn := newServerTestConnection(
		t,
		mockCtrl,
		&Config{InitialPacketSize: protocol.MinInitialPacketSize},
		false,
		connectionOptSentPacketHandler(sentPacketHandler),
		connectionOptCryptoSetup(cryptoSetup),
	).conn
	configureDatagramCapacity(conn, protocol.MinInitialPacketSize, wire.MaxDatagramSize, true)
	mtuDiscoverer := NewMockMTUDiscoverer(mockCtrl)
	conn.mtuDiscoverer = mtuDiscoverer

	const discoveredMTU protocol.ByteCount = 1452
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 42, Largest: 42}}}
	receiveTime := monotime.Now()
	conn.lastPacketReceivedTime = receiveTime
	sentPacketHandler.EXPECT().ReceivedAck(ack, protocol.Encryption1RTT, receiveTime).Return(true, nil)
	mtuDiscoverer.EXPECT().CurrentSize().Return(discoveredMTU)
	sentPacketHandler.EXPECT().SetMaxDatagramSize(discoveredMTU)
	cryptoSetup.EXPECT().SetLargest1RTTAcked(protocol.PacketNumber(42)).Return(nil)

	require.NoError(t, conn.handleAckFrame(ack, protocol.Encryption1RTT, receiveTime))
	require.Equal(t, uint32(discoveredMTU), conn.currentMTUEstimate.Load())
	want, fits := maxDatagramPayloadSize(discoveredMTU, wire.MaxDatagramSize, conn.version)
	require.True(t, fits)
	require.Equal(t, int64(want), conn.MaxDatagramPayloadSize())
}

func TestConnectionDatagramPayloadSizeResetsAtOutgoingMigrationCallSite(t *testing.T) {
	const (
		configuredInitialPacketSize protocol.ByteCount = 1452
		peerUDPLimit                protocol.ByteCount = 1200
	)
	mockCtrl := gomock.NewController(t)
	sentPacketHandler := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	oldSender := NewMockSender(mockCtrl)
	conn := newClientTestConnection(
		t,
		mockCtrl,
		&Config{InitialPacketSize: uint16(configuredInitialPacketSize)},
		false,
		connectionOptHandshakeConfirmed(),
		connectionOptSentPacketHandler(sentPacketHandler),
		connectionOptSender(oldSender),
	).conn
	configureDatagramCapacity(conn, configuredInitialPacketSize, wire.MaxDatagramSize, true)
	conn.setPeerTransportParameters(&wire.TransportParameters{
		MaxDatagramFrameSize: wire.MaxDatagramSize,
		MaxUDPPayloadSize:    peerUDPLimit,
	})
	want, fits := maxDatagramPayloadSize(peerUDPLimit, wire.MaxDatagramSize, conn.version)
	require.True(t, fits)
	require.Equal(t, int64(want), conn.MaxDatagramPayloadSize())
	mtuDiscoverer := NewMockMTUDiscoverer(mockCtrl)
	conn.mtuDiscoverer = mtuDiscoverer
	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	require.NoError(t, tr.init(false))

	now := monotime.Now()
	initialMTU := peerUDPLimit
	sentPacketHandler.EXPECT().MigratedPath(now, initialMTU)
	mtuDiscoverer.EXPECT().Reset(now, initialMTU, peerUDPLimit)
	oldSender.EXPECT().Close()

	conn.switchToNewPath(tr, now)
	t.Cleanup(func() {
		conn.sendQueue.Close()
		require.NoError(t, tr.Close())
	})
	require.Equal(t, uint32(initialMTU), conn.currentMTUEstimate.Load())
	require.Equal(t, int64(want), conn.MaxDatagramPayloadSize())
}

func TestConnectionDatagramQueuedBeforePMTUResetCanBeDiscarded(t *testing.T) {
	for _, gso := range []bool{false, true} {
		t.Run(fmt.Sprintf("gso_%t", gso), func(t *testing.T) {
			testConnectionDatagramQueuedBeforePMTUResetCanBeDiscarded(t, gso)
		})
	}
}

func testConnectionDatagramQueuedBeforePMTUResetCanBeDiscarded(t *testing.T, gso bool) {
	const (
		discoveredMTU protocol.ByteCount = 1452
		resetMTU      protocol.ByteCount = protocol.MinInitialPacketSize
	)
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	conn := newServerTestConnection(t, nil, nil, gso).conn
	conn.datagramQueue = tp.datagramQueue
	configureDatagramCapacity(conn, discoveredMTU, wire.MaxDatagramSize, true)

	oldBoundary := int(conn.MaxDatagramPayloadSize())
	require.NoError(t, conn.SendDatagram(make([]byte, oldBoundary)))
	conn.resetDatagramPMTU(resetMTU)
	require.Less(t, conn.MaxDatagramPayloadSize(), int64(oldBoundary))

	cid := tp.packer.getDestConnID()
	const pnLen = protocol.PacketNumberLen2
	maxPayloadSize := resetMTU - wire.ShortHeaderLen(cid, pnLen) - 16
	require.Greater(t, tp.datagramQueue.Peek().Length(conn.version), maxPayloadSize)
	tp.framer.EXPECT().HasData()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)

	payload := tp.packer.composeNextPacket(maxPayloadSize, false, true, monotime.Now(), conn.version)
	require.Empty(t, payload.frames)
	require.Zero(t, payload.length)
	require.Nil(t, tp.datagramQueue.Peek())

	// Capacity growth is not a connection-lifetime reliable frame budget. Once
	// the path shrinks, replaying the old boundary is rejected as too large.
	err := conn.SendDatagram(make([]byte, oldBoundary))
	var sizeErr *DatagramTooLargeError
	require.ErrorAs(t, err, &sizeErr)
	require.Equal(t, conn.MaxDatagramPayloadSize(), sizeErr.MaxDatagramPayloadSize)
}

func TestConnectionBlockedDatagramBatchRevalidatesAfterMigrationReset(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sentPacketHandler := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	oldSender := NewMockSender(mockCtrl)
	conn := newClientTestConnection(
		t,
		mockCtrl,
		&Config{InitialPacketSize: protocol.MinInitialPacketSize},
		false,
		connectionOptHandshakeConfirmed(),
		connectionOptSentPacketHandler(sentPacketHandler),
		connectionOptSender(oldSender),
	).conn
	configureDatagramCapacity(conn, protocol.MaxPacketBufferSize, wire.MaxDatagramSize, true)
	conn.setPeerTransportParameters(&wire.TransportParameters{
		MaxDatagramFrameSize: wire.MaxDatagramSize,
		MaxUDPPayloadSize:    protocol.MaxPacketBufferSize,
	})
	oldBoundary := int(conn.MaxDatagramPayloadSize())
	require.Greater(t, oldBoundary, int(conn.config.InitialPacketSize))
	for range maxDatagramSendQueueLen {
		require.NoError(t, conn.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte{1}}))
	}
	t.Cleanup(func() { conn.datagramQueue.CloseWithError(errors.New("test cleanup")) })

	result := make(chan error, 1)
	go func() { result <- conn.SendDatagrams([][]byte{make([]byte, oldBoundary)}) }()
	select {
	case err := <-result:
		t.Fatalf("batch did not block on the full queue: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	mtuDiscoverer := NewMockMTUDiscoverer(mockCtrl)
	conn.mtuDiscoverer = mtuDiscoverer
	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	require.NoError(t, tr.init(false))
	now := monotime.Now()
	initialMTU := protocol.ByteCount(conn.config.InitialPacketSize)
	sentPacketHandler.EXPECT().MigratedPath(now, initialMTU)
	mtuDiscoverer.EXPECT().Reset(now, initialMTU, protocol.ByteCount(protocol.MaxPacketBufferSize))
	oldSender.EXPECT().Close()
	conn.switchToNewPath(tr, now)
	t.Cleanup(func() {
		conn.sendQueue.Close()
		require.NoError(t, tr.Close())
	})

	conn.datagramQueue.Pop()
	select {
	case err := <-result:
		var sizeErr *DatagramTooLargeError
		require.ErrorAs(t, err, &sizeErr)
		require.Equal(t, conn.MaxDatagramPayloadSize(), sizeErr.MaxDatagramPayloadSize)
	case <-time.After(time.Second):
		t.Fatal("blocked batch was not released")
	}
	for frame := conn.datagramQueue.Peek(); frame != nil; frame = conn.datagramQueue.Peek() {
		require.Len(t, frame.Data, 1)
		conn.datagramQueue.Pop()
	}
}

func TestConnectionDatagramCapacitySynchronizesPeerParameterReplacement(t *testing.T) {
	conn := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed()).conn
	configureDatagramCapacity(conn, 1280, 700, true)
	restored := &wire.TransportParameters{MaxDatagramFrameSize: 700}
	final := &wire.TransportParameters{MaxDatagramFrameSize: 1100}
	wantRestored, ok := maxDatagramPayloadSize(1280, restored.MaxDatagramFrameSize, conn.version)
	require.True(t, ok)
	wantFinal, ok := maxDatagramPayloadSize(1280, final.MaxDatagramFrameSize, conn.version)
	require.True(t, ok)

	conn.setPeerTransportParameters(restored)
	start := make(chan struct{})
	errs := make(chan int64, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for range 10_000 {
			got := conn.MaxDatagramPayloadSize()
			if got != int64(wantRestored) && got != int64(wantFinal) {
				select {
				case errs <- got:
				default:
				}
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range 10_000 {
			conn.setPeerTransportParameters(final)
			conn.setPeerTransportParameters(restored)
		}
		conn.setPeerTransportParameters(final)
	}()
	close(start)
	wg.Wait()
	close(errs)
	for got := range errs {
		t.Fatalf("observed partially published transport parameters: %d", got)
	}
	require.Equal(t, int64(wantFinal), conn.MaxDatagramPayloadSize())
}

func TestConnectionDatagramAdmissionConcurrentWithCapacityChanges(t *testing.T) {
	conn := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed()).conn
	configureDatagramCapacityWithPeerUDPLimit(conn, 1452, wire.MaxDatagramSize, 1452, true)

	const iterations = 10_000
	start := make(chan struct{})
	errs := make(chan error, 4)
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		<-start
		for i := range iterations {
			mtu := protocol.ByteCount(1200)
			if i%2 == 0 {
				mtu = 1452
			}
			conn.resetDatagramPMTU(mtu)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := range iterations {
			limit := protocol.ByteCount(1200)
			if i%2 == 0 {
				limit = 1452
			}
			conn.setPeerTransportParameters(&wire.TransportParameters{
				MaxDatagramFrameSize: wire.MaxDatagramSize,
				MaxUDPPayloadSize:    limit,
			})
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range iterations {
			if err := conn.SendDatagram([]byte{1}); err != nil {
				errs <- err
				return
			}
			conn.datagramQueue.Pop()
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range iterations {
			if got := conn.MaxDatagramPayloadSize(); got <= 0 {
				errs <- fmt.Errorf("invalid concurrent capacity: %d", got)
				return
			}
		}
	}()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestConnectionDatagramAdmissionConcurrentCloseAndCapacityChanges(t *testing.T) {
	conn := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed()).conn
	configureDatagramCapacityWithPeerUDPLimit(conn, 1452, wire.MaxDatagramSize, 1452, true)
	for range maxDatagramSendQueueLen {
		require.NoError(t, conn.SendDatagram([]byte{1}))
	}

	const senders = 16
	start := make(chan struct{})
	results := make(chan error, senders)
	var wg sync.WaitGroup
	wg.Add(senders + 1)
	for range senders {
		go func() {
			defer wg.Done()
			<-start
			results <- conn.SendDatagram([]byte{2})
		}()
	}
	go func() {
		defer wg.Done()
		<-start
		for range 1_000 {
			conn.resetDatagramPMTU(1200)
			conn.resetDatagramPMTU(1452)
		}
	}()
	close(start)
	time.Sleep(time.Millisecond)
	closeErr := errors.New("concurrent close")
	conn.datagramQueue.CloseWithError(closeErr)
	wg.Wait()
	close(results)
	for err := range results {
		require.ErrorIs(t, err, closeErr)
	}
}

func TestConnectionDatagramCapacityConcurrentCloseQueryAndSend(t *testing.T) {
	conn := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed()).conn
	configureDatagramCapacityWithPeerUDPLimit(conn, 1452, wire.MaxDatagramSize, 1452, true)
	for range maxDatagramSendQueueLen {
		require.NoError(t, conn.SendDatagram([]byte{1}))
	}

	const (
		senders  = 16
		queriers = 16
	)
	start := make(chan struct{})
	sendersStarted := make(chan struct{}, senders)
	closed := make(chan struct{})
	closeErr := errors.New("concurrent datagram admission close")
	results := make(chan error, senders+queriers)
	var wg sync.WaitGroup
	wg.Add(senders + queriers)

	for range senders {
		go func() {
			defer wg.Done()
			<-start
			sendersStarted <- struct{}{}
			results <- conn.SendDatagram([]byte{2})
		}()
	}
	for range queriers {
		go func() {
			defer wg.Done()
			<-start
			for {
				select {
				case <-closed:
					for range 1_000 {
						if got := conn.MaxDatagramPayloadSize(); got != 0 {
							results <- fmt.Errorf("capacity after queue close: %d", got)
							return
						}
					}
					return
				default:
					_ = conn.MaxDatagramPayloadSize()
				}
			}
		}()
	}

	close(start)
	for range senders {
		<-sendersStarted
	}
	conn.datagramQueue.CloseWithError(closeErr)
	close(closed)
	wg.Wait()
	close(results)

	for result := range results {
		require.ErrorIs(t, result, closeErr)
	}
	require.Zero(t, conn.MaxDatagramPayloadSize())
}

func BenchmarkConnectionSendDatagramAdmission(b *testing.B) {
	conn := &Conn{
		perspective:   protocol.PerspectiveServer,
		peerParams:    &wire.TransportParameters{MaxDatagramFrameSize: wire.MaxDatagramSize},
		version:       protocol.Version1,
		datagramQueue: newDatagramQueue(func() {}, nil),
	}
	conn.currentMTUEstimate.Store(1400)
	payload := make([]byte, 1024)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := conn.SendDatagram(payload); err != nil {
			b.Fatal(err)
		}
		conn.datagramQueue.Pop()
	}
}

func BenchmarkConnectionRegisterPackedShortHeaderPacket(b *testing.B) {
	mockCtrl := gomock.NewController(b)
	sentPacketHandler := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	sentPacketHandler.EXPECT().SentPacket(
		gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(),
		gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(),
	).AnyTimes()
	conn := &Conn{
		sentPacketHandler: sentPacketHandler,
		connIDManager: newConnIDManager(
			protocol.ConnectionID{},
			nil,
			nil,
			nil,
		),
	}
	packet := shortHeaderPacket{PacketNumber: 1, Length: 1200}
	now := monotime.Now()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn.registerPackedShortHeaderPacket(packet, protocol.ECNNon, now)
	}
}
