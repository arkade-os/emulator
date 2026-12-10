package arkade

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

const (
	// PacketType is the extension type for the Emulator Packet.
	PacketType = 0x01
	// CompressedPacketType is the extension type for an Emulator Packet whose
	// entry scripts are each a raw DEFLATE stream (RFC 1951). The layout is otherwise
	// identical to PacketType.
	CompressedPacketType = 0x06
	// MaxEntryCount is the maximum number of entries allowed in one packet.
	MaxEntryCount = 1_000
	// MaxScriptLength is the maximum script size per entry.
	MaxScriptLength = 10_000
	// MaxWitnessLength is the maximum serialized witness size per entry.
	MaxWitnessLength = 1_000_000
	// MaxTotalEntrySize is the maximum cumulative script + witness size across
	// all entries of one packet. The per-entry caps alone would let a single
	// OP_RETURN payload drive MaxEntryCount*(MaxScriptLength+MaxWitnessLength)
	// (~1GB) of allocation before any validation runs, so parsing also spends
	// against this total budget. It is sized so one maximal entry still fits.
	MaxTotalEntrySize = MaxScriptLength + MaxWitnessLength
)

// EmulatorEntry represents a single entry in the Emulator Packet.
type EmulatorEntry struct {
	Vin     uint16         // Transaction input index (u16 LE)
	Script  []byte         // Arkade Script bytecode
	Witness wire.TxWitness // Script witness stack items
}

// EmulatorPacket is a set of EmulatorEntry items encoded as a TLV
// record inside an ARK extension OP_RETURN output.
type EmulatorPacket []EmulatorEntry

// NewPacket creates a validated EmulatorPacket from the given entries.
func NewPacket(entries ...EmulatorEntry) (EmulatorPacket, error) {
	p := EmulatorPacket(entries)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Validate checks that the packet is not empty and has no duplicate vin values.
func (p EmulatorPacket) Validate() error {
	if len(p) == 0 {
		return fmt.Errorf("empty packet")
	}
	if len(p) > MaxEntryCount {
		return fmt.Errorf("max emulator entry count exceeded, max=%d got=%d", MaxEntryCount, len(p))
	}
	seen := make(map[uint16]bool, len(p))
	for i, entry := range p {
		if len(entry.Script) == 0 {
			return fmt.Errorf("empty script at entry %d", i)
		}
		if seen[entry.Vin] {
			return fmt.Errorf("duplicate vin %d at entry %d", entry.Vin, i)
		}
		seen[entry.Vin] = true
	}
	return nil
}

// Type returns the TLV type byte for the Emulator Packet,
// implementing the extension.Packet interface.
func (p EmulatorPacket) Type() uint8 {
	return PacketType
}

// Serialize serializes the EmulatorPacket to bytes.
func (p EmulatorPacket) Serialize() ([]byte, error) {
	var buf bytes.Buffer

	// Write entry count as varint
	if err := wire.WriteVarInt(&buf, 0, uint64(len(p))); err != nil {
		return nil, fmt.Errorf("failed to write entry count: %w", err)
	}

	for i, entry := range p {
		// Write vin as u16 LE
		if err := binary.Write(&buf, binary.LittleEndian, entry.Vin); err != nil {
			return nil, fmt.Errorf("failed to write vin for entry %d: %w", i, err)
		}

		// Write script_len + script
		if err := wire.WriteVarInt(&buf, 0, uint64(len(entry.Script))); err != nil {
			return nil, fmt.Errorf("failed to write script_len for entry %d: %w", i, err)
		}
		if _, err := buf.Write(entry.Script); err != nil {
			return nil, fmt.Errorf("failed to write script for entry %d: %w", i, err)
		}

		// Write witness (serialized as wire format, length-prefixed)
		var witBuf bytes.Buffer
		if err := psbt.WriteTxWitness(&witBuf, entry.Witness); err != nil {
			return nil, fmt.Errorf("failed to serialize witness for entry %d: %w", i, err)
		}
		if err := wire.WriteVarInt(&buf, 0, uint64(witBuf.Len())); err != nil {
			return nil, fmt.Errorf("failed to write witness_len for entry %d: %w", i, err)
		}
		if _, err := buf.Write(witBuf.Bytes()); err != nil {
			return nil, fmt.Errorf("failed to write witness for entry %d: %w", i, err)
		}
	}

	return buf.Bytes(), nil
}

// serializeEmulatorPacketMasked is like Serialize, but omits the witness
// blob of every entry entirely (witness_len = 0, no witness bytes). It is the
// encoding used inside the non-standard arkade tapscript sighash, where
// witness data must be excluded from the digest so scripts can be pre-signed
// without committing to runtime witness arguments. The masked encoding is
// never broadcast — it exists only to feed sha_outputs in the digest pipeline.
func serializeEmulatorPacketMasked(p EmulatorPacket) ([]byte, error) {
	var buf bytes.Buffer

	if err := wire.WriteVarInt(&buf, 0, uint64(len(p))); err != nil {
		return nil, fmt.Errorf("failed to write entry count: %w", err)
	}

	for i, entry := range p {
		if err := binary.Write(&buf, binary.LittleEndian, entry.Vin); err != nil {
			return nil, fmt.Errorf("failed to write vin for entry %d: %w", i, err)
		}
		if err := wire.WriteVarInt(&buf, 0, uint64(len(entry.Script))); err != nil {
			return nil, fmt.Errorf("failed to write script_len for entry %d: %w", i, err)
		}
		if _, err := buf.Write(entry.Script); err != nil {
			return nil, fmt.Errorf("failed to write script for entry %d: %w", i, err)
		}
		// Mask: witness_len = 0, no witness bytes.
		if err := wire.WriteVarInt(&buf, 0, 0); err != nil {
			return nil, fmt.Errorf("failed to write masked witness_len for entry %d: %w", i, err)
		}
	}

	return buf.Bytes(), nil
}

// DeserializeEmulatorPacket deserializes an EmulatorPacket from bytes.
func DeserializeEmulatorPacket(data []byte) (EmulatorPacket, error) {
	return deserializeEmulatorPacket(data, false)
}

func deserializeEmulatorPacket(data []byte, compressed bool) (EmulatorPacket, error) {
	r := bytes.NewReader(data)

	entryCount, err := wire.ReadVarInt(r, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to read entry count: %w", err)
	}
	if entryCount > MaxEntryCount {
		return nil, fmt.Errorf("max emulator entry count exceeded, max=%d got=%d", MaxEntryCount, entryCount)
	}

	entries := make([]EmulatorEntry, 0, entryCount)
	var totalSize uint64
	var inflater scriptInflater
	for i := range entryCount {
		var entry EmulatorEntry

		// Read vin (u16 LE)
		if err := binary.Read(r, binary.LittleEndian, &entry.Vin); err != nil {
			return nil, fmt.Errorf("failed to read vin for entry %d: %w", i, err)
		}

		// Read script
		scriptLen, err := wire.ReadVarInt(r, 0)
		if err != nil {
			return nil, fmt.Errorf("failed to read script_len for entry %d: %w", i, err)
		}
		if scriptLen > MaxScriptLength {
			return nil, fmt.Errorf("max emulator script length exceeded, max=%d got=%d", MaxScriptLength, scriptLen)
		}
		totalSize += scriptLen
		if totalSize > MaxTotalEntrySize {
			return nil, fmt.Errorf("max emulator total entry size exceeded, max=%d got=%d", MaxTotalEntrySize, totalSize)
		}
		// Never allocate a declared length the remaining input cannot supply.
		if scriptLen > uint64(r.Len()) {
			return nil, fmt.Errorf("failed to read script for entry %d: %w", i, io.ErrUnexpectedEOF)
		}
		entry.Script = make([]byte, scriptLen)
		if _, err := io.ReadFull(r, entry.Script); err != nil {
			return nil, fmt.Errorf("failed to read script for entry %d: %w", i, err)
		}
		if compressed {
			entry.Script, err = inflater.inflate(entry.Script)
			if err != nil {
				return nil, fmt.Errorf("failed to decompress script for entry %d: %w", i, err)
			}
			// Budget the decompressed size, or MaxEntryCount tiny streams
			// could each expand to MaxScriptLength.
			totalSize += uint64(len(entry.Script))
			if totalSize > MaxTotalEntrySize+scriptLen {
				return nil, fmt.Errorf("max emulator total entry size exceeded, max=%d got=%d", MaxTotalEntrySize, totalSize-scriptLen)
			}
			totalSize -= scriptLen
		}

		// Read witness (raw bytes, then decode to TxWitness)
		witnessLen, err := wire.ReadVarInt(r, 0)
		if err != nil {
			return nil, fmt.Errorf("failed to read witness_len for entry %d: %w", i, err)
		}
		if witnessLen > MaxWitnessLength {
			return nil, fmt.Errorf("max emulator witness length exceeded, max=%d got=%d", MaxWitnessLength, witnessLen)
		}
		totalSize += witnessLen
		if totalSize > MaxTotalEntrySize {
			return nil, fmt.Errorf("max emulator total entry size exceeded, max=%d got=%d", MaxTotalEntrySize, totalSize)
		}
		// Never allocate a declared length the remaining input cannot supply.
		if witnessLen > uint64(r.Len()) {
			return nil, fmt.Errorf("failed to read witness for entry %d: %w", i, io.ErrUnexpectedEOF)
		}
		witnessBytes := make([]byte, witnessLen)
		if _, err := io.ReadFull(r, witnessBytes); err != nil {
			return nil, fmt.Errorf("failed to read witness for entry %d: %w", i, err)
		}
		if len(witnessBytes) > 0 {
			entry.Witness, err = txutils.ReadTxWitness(witnessBytes)
			if err != nil {
				return nil, fmt.Errorf("failed to decode witness for entry %d: %w", i, err)
			}
		}

		entries = append(entries, entry)
	}

	if r.Len() != 0 {
		return nil, fmt.Errorf("unexpected %d trailing bytes", r.Len())
	}

	return NewPacket(entries...)
}

// CompressedEmulatorPacket is an EmulatorPacket carried under
// CompressedPacketType. Signatures and script hashes are unaffected by the
// choice of encoding.
type CompressedEmulatorPacket EmulatorPacket

func (p CompressedEmulatorPacket) Type() uint8 {
	return CompressedPacketType
}

func (p CompressedEmulatorPacket) Serialize() ([]byte, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("failed to create deflate writer: %w", err)
	}
	out := make(EmulatorPacket, len(p))
	for i, entry := range p {
		if len(entry.Script) > MaxScriptLength {
			return nil, fmt.Errorf("max emulator script length exceeded, max=%d got=%d", MaxScriptLength, len(entry.Script))
		}
		buf.Reset()
		w.Reset(&buf)
		if _, err := w.Write(entry.Script); err != nil {
			return nil, fmt.Errorf("failed to compress script for entry %d: %w", i, err)
		}
		if err := w.Close(); err != nil {
			return nil, fmt.Errorf("failed to compress script for entry %d: %w", i, err)
		}
		// An incompressible script near the cap can grow past it.
		if buf.Len() > MaxScriptLength {
			return nil, fmt.Errorf("compressed script of entry %d exceeds max length %d", i, MaxScriptLength)
		}
		entry.Script = bytes.Clone(buf.Bytes())
		out[i] = entry
	}
	return out.Serialize()
}

// scriptInflater reuses one DEFLATE reader across the entries of a packet:
// a fresh reader per entry costs ~40KB, which MaxEntryCount tiny entries
// would turn into tens of megabytes of garbage per parse.
type scriptInflater struct {
	src bytes.Reader
	fr  io.ReadCloser
}

func (d *scriptInflater) inflate(data []byte) ([]byte, error) {
	d.src.Reset(data)
	if d.fr == nil {
		d.fr = flate.NewReader(&d.src)
	} else if err := d.fr.(flate.Resetter).Reset(&d.src, nil); err != nil {
		return nil, err
	}
	script, err := io.ReadAll(io.LimitReader(d.fr, MaxScriptLength+1))
	if err != nil {
		return nil, err
	}
	if len(script) > MaxScriptLength {
		return nil, fmt.Errorf("max emulator script length exceeded, max=%d", MaxScriptLength)
	}
	// flate reads a bytes.Reader byte by byte, so whatever is left once the
	// stream ends is trailing data.
	if d.src.Len() != 0 {
		return nil, fmt.Errorf("unexpected %d trailing bytes after deflate stream", d.src.Len())
	}
	return script, nil
}

// findEmulatorPacket returns the emulator packet carried by ext under either
// packet type, and its index in ext. It returns (nil, -1, nil) if ext carries
// no emulator packet.
func findEmulatorPacket(ext extension.Extension) (EmulatorPacket, int, error) {
	idx := -1
	for i, pkt := range ext {
		if t := pkt.Type(); t != PacketType && t != CompressedPacketType {
			continue
		}
		if idx != -1 {
			return nil, -1, fmt.Errorf("extension carries both a plain and a compressed emulator packet")
		}
		idx = i
	}
	if idx == -1 {
		return nil, -1, nil
	}
	unknown, ok := ext[idx].(extension.UnknownPacket)
	if !ok {
		return nil, -1, nil
	}
	packet, err := deserializeEmulatorPacket(unknown.Data, unknown.PacketType == CompressedPacketType)
	if err != nil {
		return nil, -1, err
	}
	return packet, idx, nil
}

// FindEmulatorPacket scans a transaction's outputs for an OP_RETURN
// containing an ARK TLV stream with an Emulator Packet (Type 0x01, or its
// compressed-script form 0x06). Returns the parsed packet, or nil if no packet is
// found.
func FindEmulatorPacket(tx *wire.MsgTx) (EmulatorPacket, error) {
	ext, err := extension.NewExtensionFromTx(tx)
	if err != nil {
		if errors.Is(err, extension.ErrExtensionNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to parse extension: %w", err)
	}
	packet, _, err := findEmulatorPacket(ext)
	if err != nil {
		return nil, err
	}
	// Entries index this transaction's inputs. Reject out-of-range vins
	// here, before any per-entry work is done downstream.
	for i, entry := range packet {
		if int(entry.Vin) >= len(tx.TxIn) {
			return nil, fmt.Errorf(
				"input index out of range: vin %d out of range at entry %d, tx has %d inputs",
				entry.Vin, i, len(tx.TxIn),
			)
		}
	}
	return packet, nil
}
