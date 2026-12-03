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

// TxCache memoizes what is derived from a transaction alone: its txid, stripped
// size, sighash midstates, masked outputs digest and extension packets. Each
// costs O(transaction) to compute, so recomputing it per input or per opcode
// multiplies that cost by the input count or the script length.
//
// Share one cache, via WithTxCache, across the executions of every input of a
// transaction, all using the same prevout fetcher. It is not safe for
// concurrent use.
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

// NewTxCache returns an empty cache, bound to the first transaction it is used
// with.
func NewTxCache() *TxCache {
	return &TxCache{}
}

// WithTxCache shares the transaction cache with this execution. A nil cache
// leaves the execution with its own.
func WithTxCache(c *TxCache) ExecuteOption {
	return func(engine *Engine) {
		if c != nil {
			engine.cache = c
		}
	}
}

// bind ties the cache to tx, failing if it already serves another transaction.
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
	// a serialized transaction is never empty, so 0 means not computed yet
	if c.size == 0 {
		c.size = c.tx.SerializeSizeStripped()
	}
	return c.size
}

// sigHashes returns the taproot sighash midstates. It fails closed when the
// fetcher misses an input: the midstates commit to every input's amount and
// script, so a miss is either hashed as a fabricated zero value the
// introspection opcodes also see, or panics.
func (c *TxCache) sigHashes(fetcher ArkPrevOutFetcher) (*txscript.TxSigHashes, error) {
	if c.hashes == nil {
		for i, txIn := range c.tx.TxIn {
			if fetcher.FetchPrevOutput(txIn.PreviousOutPoint) == nil {
				return nil, fmt.Errorf("no prevout found for input %d", i)
			}
		}
		c.hashes = txscript.NewTxSigHashes(c.tx, fetcher)
	}
	return c.hashes, nil
}

// packets returns the asset packet, the work one walk of it costs, and the
// emulator packet. Either packet is nil when the transaction carries none.
func (c *TxCache) packets() (asset.Packet, int, EmulatorPacket, error) {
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

// txPacket returns the serialized extension packet of the given type, nil if
// the transaction carries none.
func (c *TxCache) txPacket(packetType uint8) ([]byte, error) {
	if c.txPackets == nil {
		c.txPackets = newPacketSet(c.tx)
	}
	return c.txPackets.get(packetType)
}

// inputPacket is txPacket for prevTx, the previous ark transaction of the input
// spending outpoint. The fetcher is the same for every user of the cache, so
// the outpoint identifies prevTx.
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

// packetSet holds the serialized packets of one transaction's extension, or the
// reason the extension failed to parse.
type packetSet struct {
	byType map[uint8]serializedPacket
	err    error
}

// serializedPacket is a packet's content, or the reason it failed to serialize.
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
		// the first packet of a type wins
		if _, ok := set.byType[pkt.Type()]; ok {
			continue
		}
		content, err := pkt.Serialize()
		if err != nil {
			err = fmt.Errorf("failed to serialize packet type %d: %w", pkt.Type(), err)
		} else if content == nil {
			// nil means absent, so a present packet is never nil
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
