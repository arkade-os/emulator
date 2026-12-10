package arkade

import (
	"bytes"
	"compress/flate"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/asset"
	"github.com/arkade-os/arkd/pkg/ark-lib/extension"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

func deflate(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write(src)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// rawCompressedPacket encodes a one-entry compressed packet whose script
// field is exactly stream, bypassing CompressedEmulatorPacket's own encoder.
func rawCompressedPacket(t *testing.T, stream []byte) []byte {
	t.Helper()
	data, err := EmulatorPacket{{Vin: 0, Script: stream}}.Serialize()
	require.NoError(t, err)
	return data
}

func TestCompressedEmulatorPacketRoundTrip(t *testing.T) {
	t.Parallel()

	packet, err := NewPacket(
		EmulatorEntry{
			Vin:     0,
			Script:  bytes.Repeat([]byte{OP_DUP, OP_SHA256, OP_DROP}, 3000),
			Witness: wire.TxWitness{[]byte("secret"), {0xaa, 0xbb}},
		},
		EmulatorEntry{Vin: 1, Script: []byte{OP_TRUE}, Witness: wire.TxWitness{{0x01}}},
	)
	require.NoError(t, err)

	plain, err := packet.Serialize()
	require.NoError(t, err)
	compressed, err := CompressedEmulatorPacket(packet).Serialize()
	require.NoError(t, err)
	require.Less(t, len(compressed), len(plain)/10)

	got, err := deserializeEmulatorPacket(compressed, true)
	require.NoError(t, err)
	require.Equal(t, packet, got)

	ext, err := extension.Extension{CompressedEmulatorPacket(packet)}.TxOut()
	require.NoError(t, err)
	tx := &wire.MsgTx{TxIn: []*wire.TxIn{{}, {}}, TxOut: []*wire.TxOut{ext}}
	got, err = FindEmulatorPacket(tx)
	require.NoError(t, err)
	require.Equal(t, packet, got)
}

func TestCompressedEmulatorPacketRejects(t *testing.T) {
	t.Parallel()

	script := bytes.Repeat([]byte{OP_NOP}, 64)
	stream := deflate(t, script)

	cases := map[string][]byte{
		"not deflate":            script,
		"trailing byte":          append(bytes.Clone(stream), 0x00),
		"second stream":          append(bytes.Clone(stream), stream...),
		"truncated stream":       stream[:len(stream)-1],
		"empty script":           deflate(t, nil),
		"script over max length": deflate(t, make([]byte, MaxScriptLength+1)),
		"bomb":                   deflate(t, make([]byte, 1<<20)),
	}
	for name, field := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := deserializeEmulatorPacket(rawCompressedPacket(t, field), true)
			require.Error(t, err)
		})
	}

	t.Run("max length script accepted", func(t *testing.T) {
		field := deflate(t, make([]byte, MaxScriptLength))
		got, err := deserializeEmulatorPacket(rawCompressedPacket(t, field), true)
		require.NoError(t, err)
		require.Len(t, got[0].Script, MaxScriptLength)
	})
}

func TestCompressedEmulatorPacketTotalSizeBudget(t *testing.T) {
	t.Parallel()

	build := func(n int) []byte {
		entries := make(CompressedEmulatorPacket, n)
		for i := range entries {
			entries[i] = EmulatorEntry{Vin: uint16(i), Script: make([]byte, MaxScriptLength)}
		}
		data, err := entries.Serialize()
		require.NoError(t, err)
		return data
	}

	// Each entry also spends one byte on its empty witness.
	fits := MaxTotalEntrySize / (MaxScriptLength + 1)
	_, err := deserializeEmulatorPacket(build(fits), true)
	require.NoError(t, err)
	_, err = deserializeEmulatorPacket(build(fits+1), true)
	require.ErrorContains(t, err, "max emulator total entry size exceeded")
}

func TestFindEmulatorPacketRejectsBothEncodings(t *testing.T) {
	t.Parallel()

	packet, err := NewPacket(EmulatorEntry{Vin: 0, Script: []byte{OP_TRUE}})
	require.NoError(t, err)
	out, err := extension.Extension{packet, CompressedEmulatorPacket(packet)}.TxOut()
	require.NoError(t, err)

	_, err = FindEmulatorPacket(&wire.MsgTx{TxIn: []*wire.TxIn{{}}, TxOut: []*wire.TxOut{out}})
	require.ErrorContains(t, err, "both a plain and a compressed")
}

func TestArkadeSighashIgnoresPacketCompression(t *testing.T) {
	t.Parallel()

	plainTx, prevOuts, leafScript := buildSighashFixture(t)
	packet, err := FindEmulatorPacket(plainTx)
	require.NoError(t, err)

	ap, err := asset.NewPacket([]asset.AssetGroup{fallbackFuzzAssetGroup()})
	require.NoError(t, err)
	compressedTx := plainTx.Copy()
	compressedTx.TxOut[1].PkScript, err = extension.Extension{ap, CompressedEmulatorPacket(packet)}.Serialize()
	require.NoError(t, err)
	require.NotEqual(t, plainTx.TxOut[1].PkScript, compressedTx.TxOut[1].PkScript)

	fetcher := fetcherFor(prevOuts)
	for _, flag := range []txscript.SigHashType{txscript.SigHashAll, txscript.SigHashSingle} {
		require.Equal(t,
			arkadeDigest(t, plainTx, 0, fetcher, leafScript, flag),
			arkadeDigest(t, compressedTx, 0, fetcher, leafScript, flag),
		)
	}
}

// Vectors shared with the other implementations. DEFLATE output is not
// canonical, so they pin decoding only.
func TestCompressedEmulatorPacketFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/emulator_packet_compressed.json")
	require.NoError(t, err)
	var fix struct {
		Valid []struct {
			Name    string     `json:"name"`
			Encoded string     `json:"encoded"`
			Entries []rawEntry `json:"entries"`
		} `json:"valid"`
		Invalid []struct {
			Name    string `json:"name"`
			Encoded string `json:"encoded"`
		} `json:"invalid"`
	}
	require.NoError(t, json.Unmarshal(raw, &fix))
	require.NotEmpty(t, fix.Valid)
	require.NotEmpty(t, fix.Invalid)

	for _, f := range fix.Valid {
		t.Run(f.Name, func(t *testing.T) {
			data, err := hex.DecodeString(f.Encoded)
			require.NoError(t, err)
			got, err := deserializeEmulatorPacket(data, true)
			require.NoError(t, err)
			require.Equal(t, EmulatorPacket(decodeEntries(f.Entries)), got)
		})
	}
	for _, f := range fix.Invalid {
		t.Run(f.Name, func(t *testing.T) {
			data, err := hex.DecodeString(f.Encoded)
			require.NoError(t, err)
			_, err = deserializeEmulatorPacket(data, true)
			require.Error(t, err)
		})
	}
}
