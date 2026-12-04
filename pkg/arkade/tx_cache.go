package arkade

import (
	"errors"
	"fmt"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// TxCache memoizes what is derived from a transaction alone, so that executing
// each of its inputs does not recompute it. A cache serves one transaction and
// one prevout fetcher. It is not safe for concurrent use.
type TxCache struct {
	tx *wire.MsgTx

	txHash *chainhash.Hash
	size   int
	hashes *txscript.TxSigHashes

	packetsParsed  bool
	assetPacket    asset.Packet
	assetWork      int
	emulatorPacket EmulatorPacket
	packetsErr     error

	maskedDone bool
	masked     *maskedTx
	maskedErr  error

	txPackets    *packetSet
	inputPackets map[wire.OutPoint]*packetSet
}

// NewTxCache returns a cache bound to the first transaction it is used with.
func NewTxCache() *TxCache {
	return &TxCache{}
}

// WithTxCache makes the execution use c, shared with the executions of the
// other inputs of the same transaction. A nil c is ignored.
func WithTxCache(c *TxCache) ExecuteOption {
	return func(engine *Engine) {
		if c != nil {
			engine.cache = c
		}
	}
}

func (c *TxCache) bind(tx *wire.MsgTx) error {
	if c.tx == nil {
		c.tx = tx
	}
	if c.tx != tx {
		return fmt.Errorf("tx cache is bound to a different transaction")
	}
	return nil
}

func (c *TxCache) txID() chainhash.Hash {
	if c.txHash == nil {
		h := c.tx.TxHash()
		c.txHash = &h
	}
	return *c.txHash
}

func (c *TxCache) strippedSize() int {
	if c.size == 0 {
		c.size = c.tx.SerializeSizeStripped()
	}
	return c.size
}

func (c *TxCache) sigHashes(fetcher ArkPrevOutFetcher) (*txscript.TxSigHashes, error) {
	if c.hashes == nil {
		// fail closed when the fetcher misses: the sighash midstates commit to every
		// input's amount and script, so a miss is either signed as a fabricated zero
		// value the introspection opcodes also see, or panics while hashing them
		for i, txIn := range c.tx.TxIn {
			if fetcher.FetchPrevOutput(txIn.PreviousOutPoint) == nil {
				return nil, fmt.Errorf("no prevout found for input %d", i)
			}
		}
		c.hashes = txscript.NewTxSigHashes(c.tx, fetcher)
	}
	return c.hashes, nil
}

func (c *TxCache) packets() (
	assets asset.Packet, assetWork int, emulator EmulatorPacket, err error,
) {
	if !c.packetsParsed {
		c.packetsParsed = true
		c.packetsErr = c.parsePackets()
	}
	return c.assetPacket, c.assetWork, c.emulatorPacket, c.packetsErr
}

func (c *TxCache) parsePackets() error {
	ext, err := extension.NewExtensionFromTx(c.tx)
	if err != nil {
		if !errors.Is(err, extension.ErrExtensionNotFound) {
			return fmt.Errorf("failed to parse extension: %w", err)
		}
	} else if ap := ext.GetAssetPacket(); ap != nil {
		c.assetPacket = ap
		c.assetWork = assetPacketWork(ap)
	}

	c.emulatorPacket, err = FindEmulatorPacket(c.tx)
	if err != nil {
		return fmt.Errorf("failed to parse emulator packet: %w", err)
	}
	return nil
}

func (c *TxCache) maskedTx() (*maskedTx, error) {
	if !c.maskedDone {
		c.maskedDone = true
		c.masked, c.maskedErr = newMaskedTx(c.tx)
	}
	return c.masked, c.maskedErr
}

func (c *TxCache) txPacket(packetType uint8) ([]byte, error) {
	if c.txPackets == nil {
		c.txPackets = newPacketSet(c.tx)
	}
	return c.txPackets.get(packetType)
}

func (c *TxCache) inputPacket(outpoint wire.OutPoint, prevTx *wire.MsgTx, packetType uint8) ([]byte, error) {
	set, ok := c.inputPackets[outpoint]
	if !ok {
		if c.inputPackets == nil {
			c.inputPackets = make(map[wire.OutPoint]*packetSet)
		}
		set = newPacketSet(prevTx)
		c.inputPackets[outpoint] = set
	}
	return set.get(packetType)
}

type packetSet struct {
	byType map[uint8]serializedPacket
	err    error
}

type serializedPacket struct {
	content []byte
	err     error
}

func newPacketSet(tx *wire.MsgTx) *packetSet {
	ext, err := extension.NewExtensionFromTx(tx)
	if err != nil {
		if errors.Is(err, extension.ErrExtensionNotFound) {
			return &packetSet{}
		}
		return &packetSet{err: fmt.Errorf("failed to parse extension: %w", err)}
	}

	set := &packetSet{byType: make(map[uint8]serializedPacket, len(ext))}
	for _, pkt := range ext {
		if _, ok := set.byType[pkt.Type()]; ok {
			continue
		}
		content, err := pkt.Serialize()
		if err != nil {
			err = fmt.Errorf("failed to serialize packet type %d: %w", pkt.Type(), err)
		} else if content == nil {
			content = []byte{}
		}
		set.byType[pkt.Type()] = serializedPacket{content: content, err: err}
	}
	return set
}

func (s *packetSet) get(packetType uint8) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	p := s.byType[packetType]
	return p.content, p.err
}
