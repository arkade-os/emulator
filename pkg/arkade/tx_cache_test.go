package arkade

import (
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestExecuteWithSharedTxCache checks that a cache serves every execution of
// its transaction, and that Execute fails closed when it is misused.
func TestExecuteWithSharedTxCache(t *testing.T) {
	s := &ArkadeScript{script: []byte{OP_1}}
	tx := &wire.MsgTx{TxIn: []*wire.TxIn{{}}}
	fetcher := fetcherFor(map[wire.OutPoint]*wire.TxOut{{}: {}})
	cache := NewTxCache()

	require.NoError(t, s.Execute(tx, fetcher, 0, WithTxCache(cache)))
	require.NoError(t, s.Execute(tx, fetcher, 0, WithTxCache(cache)))

	err := s.Execute(tx.Copy(), fetcher, 0, WithTxCache(cache))
	require.ErrorContains(t, err, "bound to a different transaction")

	// the cached midstates hide that this fetcher misses the prevout
	err = s.Execute(tx, fetcherFor(nil), 0, WithTxCache(cache))
	require.ErrorContains(t, err, "no prevout found for input 0")
}
