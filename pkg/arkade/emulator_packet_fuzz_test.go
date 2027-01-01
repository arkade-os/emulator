package arkade

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func FuzzDeserializeEmulatorPacket(f *testing.F) {
	fix := readFixtures(f)

	for _, tc := range fix.Valid {
		data, err := hex.DecodeString(tc.Encoded)
		require.NoError(f, err)
		f.Add(data)
	}

	for _, tc := range fix.Invalid {
		if tc.Encoded == "" {
			continue
		}
		data, err := hex.DecodeString(tc.Encoded)
		require.NoError(f, err)
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		packet, err := DeserializeEmulatorPacket(data)
		if err != nil {
			return
		}

		reencoded, err := packet.Serialize()
		require.NoError(t, err)

		_, err = DeserializeEmulatorPacket(reencoded)
		require.NoError(t, err)
	})
}

func FuzzDeserializeCompressedEmulatorPacket(f *testing.F) {
	fix := readFixtures(f)

	for _, tc := range fix.Valid {
		data, err := CompressedEmulatorPacket(tc.Packet).Serialize()
		require.NoError(f, err)
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		packet, err := deserializeEmulatorPacket(data, true)
		if err != nil {
			return
		}
		for _, entry := range packet {
			require.LessOrEqual(t, len(entry.Script), MaxScriptLength)
		}

		reencoded, err := CompressedEmulatorPacket(packet).Serialize()
		require.NoError(t, err)

		got, err := deserializeEmulatorPacket(reencoded, true)
		require.NoError(t, err)
		require.Len(t, got, len(packet))
		for i := range packet {
			require.Equal(t, packet[i].Script, got[i].Script)
		}
	})
}
