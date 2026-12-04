package arkade

import (
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

func TestExecuteWithSharedTxCache(t *testing.T) {
	s := &ArkadeScript{script: []byte{OP_1}}
	tx := &wire.MsgTx{TxIn: []*wire.TxIn{{}}}
	fetcher := fetcherFor(map[wire.OutPoint]*wire.TxOut{{}: {}})
	cache := NewTxCache()

	t.Run("serves every execution of its transaction", func(t *testing.T) {
		require.NoError(t, s.Execute(tx, fetcher, 0, WithTxCache(cache)))
		require.NoError(t, s.Execute(tx, fetcher, 0, WithTxCache(cache)))
	})

	t.Run("rejects another transaction", func(t *testing.T) {
		err := s.Execute(tx.Copy(), fetcher, 0, WithTxCache(cache))
		require.ErrorContains(t, err, "bound to a different transaction")
	})

	t.Run("rejects a fetcher missing the prevout", func(t *testing.T) {
		err := s.Execute(tx, fetcherFor(nil), 0, WithTxCache(cache))
		require.ErrorContains(t, err, "no prevout found for input 0")
	})
}
