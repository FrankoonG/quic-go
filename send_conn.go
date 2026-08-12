package quic

import (
	"errors"
	"io"
	"net"
	"sync/atomic"

	"github.com/FrankoonG/quic-go/internal/protocol"
	"github.com/FrankoonG/quic-go/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	WriteTo([]byte, net.Addr) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	ChangeRemoteAddr(addr net.Addr, info packetInfo)

	capabilities() connCapabilities
}

type remoteAddrInfo struct {
	addr net.Addr
	oob  []byte
}

type sconn struct {
	rawConn

	localAddr net.Addr

	remoteAddrInfo atomic.Pointer[remoteAddrInfo]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	gotGSOError atomic.Bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	wroteFirstPacket bool
}

var _ sendConn = &sconn{}

func newSendConn(c rawConn, remote net.Addr, info packetInfo, logger utils.Logger) *sconn {
	localAddr := c.LocalAddr()
	if info.addr.IsValid() {
		if udpAddr, ok := localAddr.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.addr.AsSlice()
			localAddr = &addrCopy
		}
	}

	oob := info.OOB()
	// increase oob slice capacity, so we can add the UDP_SEGMENT and ECN control messages without allocating
	l := len(oob)
	oob = append(oob, make([]byte, 64)...)[:l]
	sc := &sconn{
		rawConn:   c,
		localAddr: localAddr,
		logger:    logger,
	}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: remote,
		oob:  oob,
	})
	return sc
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && isGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError.Store(true)
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", ai.addr)
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := len(p)
			if l > int(gsoSize) {
				l = int(gsoSize)
			}
			if err := c.writePacket(p[:l], ai.addr, ai.oob, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
}

func (c *sconn) WriteBatch(entries []queueEntry) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	ai := c.remoteAddrInfo.Load()
	if c.gotGSOError.Load() {
		for i := range entries {
			if err := c.writeWithoutGSO(entries[i], ai); err != nil {
				return i, err
			}
		}
		return len(entries), nil
	}
	writer, ok := c.rawConn.(rawPacketBatchWriter)
	if !ok {
		for i := range entries {
			if err := c.Write(entries[i].buf.Data, entries[i].gsoSize, entries[i].ecn); err != nil {
				return i, err
			}
		}
		return len(entries), nil
	}

	writes, sourceEnds := coalesceQueueEntries(entries)
	completedWrites, err := writer.WritePacketBatch(writes, ai.addr, ai.oob)
	if err != nil && completedWrites == 0 && !c.wroteFirstPacket && isPermissionError(err) {
		completedWrites, err = writer.WritePacketBatch(writes, ai.addr, ai.oob)
	}
	c.wroteFirstPacket = true
	if completedWrites < 0 || completedWrites > len(writes) {
		return 0, errors.New("invalid UDP batch completion count")
	}
	completedEntries := 0
	if completedWrites > 0 {
		completedEntries = sourceEnds[completedWrites-1]
	}
	if err == nil && completedWrites != len(writes) {
		err = io.ErrShortWrite
	}
	if err == nil || !isGSOError(err) {
		return completedEntries, err
	}

	c.gotGSOError.Store(true)
	if c.logger.Debug() {
		c.logger.Debugf("GSO failed when batch sending to %s", ai.addr)
	}
	for i := completedEntries; i < len(entries); i++ {
		if writeErr := c.writeWithoutGSO(entries[i], ai); writeErr != nil {
			return i, writeErr
		}
	}
	return len(entries), nil
}

const maxCoalescedGSOSegments = 64

// coalesceQueueEntries combines only packets that were already independently
// admitted by congestion control and pacing. It doesn't delay the send queue
// or create another packet. A short segment terminates a super-packet so QUIC
// packet boundaries remain identical after UDP segmentation.
func coalesceQueueEntries(entries []queueEntry) ([]packetWrite, []int) {
	writes := make([]packetWrite, 0, len(entries))
	sourceEnds := make([]int, 0, len(entries))
	for first := 0; first < len(entries); {
		entry := entries[first]
		end := first + 1
		total := len(entry.buf.Data)
		segmentSize := int(entry.gsoSize)
		for segmentSize > 0 && end < len(entries) &&
			entries[end].gsoSize == entry.gsoSize && entries[end].ecn == entry.ecn &&
			total%segmentSize == 0 {
			nextTotal := total + len(entries[end].buf.Data)
			segments := (nextTotal + segmentSize - 1) / segmentSize
			if nextTotal > protocol.MaxLargePacketBufferSize || segments > maxCoalescedGSOSegments {
				break
			}
			total = nextTotal
			end++
		}

		payload := entry.buf.Data
		if end > first+1 {
			payload = make([]byte, 0, total)
			for i := first; i < end; i++ {
				payload = append(payload, entries[i].buf.Data...)
			}
		}
		writes = append(writes, packetWrite{data: payload, gsoSize: entry.gsoSize, ecn: entry.ecn})
		sourceEnds = append(sourceEnds, end)
		first = end
	}
	return writes, sourceEnds
}

func (c *sconn) writeWithoutGSO(entry queueEntry, ai *remoteAddrInfo) error {
	payload := entry.buf.Data
	segmentSize := int(entry.gsoSize)
	if segmentSize <= 0 {
		segmentSize = len(payload)
	}
	for len(payload) > 0 {
		length := min(len(payload), segmentSize)
		if err := c.writePacket(payload[:length], ai.addr, ai.oob, 0, entry.ecn); err != nil {
			return err
		}
		payload = payload[length:]
	}
	return nil
}

func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket && isPermissionError(err) {
		_, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return err
}

func (c *sconn) WriteTo(b []byte, addr net.Addr) error {
	_, err := c.WritePacket(b, addr, nil, 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() connCapabilities {
	capabilities := c.rawConn.capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError.Load()
	}
	return capabilities
}

func (c *sconn) ChangeRemoteAddr(addr net.Addr, info packetInfo) {
	c.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: addr,
		oob:  info.OOB(),
	})
}

func (c *sconn) RemoteAddr() net.Addr { return c.remoteAddrInfo.Load().addr }
func (c *sconn) LocalAddr() net.Addr  { return c.localAddr }
