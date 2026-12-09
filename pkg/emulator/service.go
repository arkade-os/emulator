// Package emulator executes ArkadeScript on Ark transactions.
package emulator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/arkade-os/emulator/pkg/arkade"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	log "github.com/sirupsen/logrus"
)

type Service interface {
	EmulateOffchainTx(context.Context, OffchainTx, OffchainData) ([]SignRequest, error)
	EmulateBatchRegistration(context.Context, Proof, OffchainData) ([]SignRequest, error)
	EmulateOnchainTx(context.Context, OnchainTx) ([]SignRequest, error)
	EmulateBatchFinalization(context.Context, BatchFinalization) ([]SignRequest, error)
}

type service struct {
	computeLimits arkade.ComputeLimits
	signerStatus  *arkade.SignerStatus
}

type Option func(*service)

// WithSignerStatus accepts signer upgrades checked against status. Without it,
// transactions requesting one are rejected.
func WithSignerStatus(status arkade.SignerStatus) Option {
	return func(s *service) { s.signerStatus = &status }
}

func New(computeLimits arkade.ComputeLimits, opts ...Option) Service {
	s := &service{computeLimits: computeLimits}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// EmulateOffchainTx runs every emulator packet script on the ark tx and returns, per entry, the ark input and checkpoint input to sign.
func (s *service) EmulateOffchainTx(
	ctx context.Context, tx OffchainTx, data OffchainData,
) ([]SignRequest, error) {
	arkPtx := tx.ArkTx
	txid, scripts, err := txScripts(arkPtx, offchainTxError)
	if err != nil {
		return nil, err
	}
	for i, checkpoint := range tx.Checkpoints {
		if arkade.HasSignerUpgradeField(checkpoint) {
			return nil, offchainTxError(txid, fmt.Errorf("checkpoint %d: %w", i, errUnevaluatedSignerUpgrade))
		}
	}
	evaluated, err := s.evaluatedTx(arkPtx)
	if err != nil {
		return nil, offchainTxError(txid, err)
	}
	if len(scripts) == 0 {
		return nil, nil
	}

	indexedCheckpoints, err := indexCheckpoints(arkPtx, tx.Checkpoints)
	if err != nil {
		return nil, offchainTxError(txid, err)
	}

	prevOutFetcher, err := prevOutFetcherForArkTx(arkPtx, tx.Checkpoints)
	if err != nil {
		return nil, offchainTxError(txid, fmt.Errorf("failed to create prevout fetcher: %w", err))
	}

	opts := s.executeOptions()

	requests := make([]SignRequest, 0, 2*len(scripts))
	for _, rs := range scripts {
		inputIndex, script := rs.vin, rs.script
		inputTxid := arkPtx.UnsignedTx.TxIn[inputIndex].PreviousOutPoint.Hash.String()
		checkpointPtx := indexedCheckpoints[inputTxid]
		arkOutpoint := arkPtx.UnsignedTx.TxIn[inputIndex].PreviousOutPoint
		if err := validateCheckpoint(
			arkPtx, inputIndex, checkpointPtx, prevOutFetcher.fetchVtxoPrevOut(arkOutpoint), script.TapLeaf(),
		); err != nil {
			return nil, offchainTxError(txid, fmt.Errorf("invalid checkpoint for ark input %d checkpoint_txid=%s: %w", inputIndex, inputTxid, err))
		}
		prevArkTx := prevOutFetcher.FetchPrevOutArkTx(arkOutpoint)
		if prevArkTx == nil {
			return nil, offchainTxError(txid, fmt.Errorf("prevout ark tx not found for input %d", inputIndex))
		}
		vtxoOutpoint := wire.OutPoint{
			Hash: prevArkTx.TxHash(), Index: prevOutFetcher.prevOutIdxs[arkOutpoint],
		}
		expiry, err := expiryForScript(script.Script(), vtxoOutpoint, data.VtxoExpiries)
		if err != nil {
			return nil, offchainTxError(txid, fmt.Errorf("input %d: expiry: %w", inputIndex, err))
		}

		logger := log.WithFields(log.Fields{"ark_txid": arkPtx.UnsignedTx.TxID(), "input_index": inputIndex})
		logger.Debugf("executing arkade script: %x", script.Script())
		if err := script.Execute(
			evaluated,
			prevOutFetcher,
			inputIndex,
			append(opts, arkade.WithExpiry(expiry))...,
		); err != nil {
			return nil, offchainTxError(txid, fmt.Errorf("input %d: %w", inputIndex, err))
		}
		logger.Debugf("execution of %x succeeded", script.Script())

		arkReq, err := newSignRequest(arkPtx, inputIndex, script)
		if err != nil {
			return nil, offchainTxError(txid, fmt.Errorf("cannot request signature for input %d: %w", inputIndex, err))
		}
		cpReq, err := newSignRequest(checkpointPtx, 0, script)
		if err != nil {
			return nil, offchainTxError(txid, fmt.Errorf("cannot request signature for checkpoint input 0 (checkpoint_txid=%s, ark input %d): %w", inputTxid, inputIndex, err))
		}
		requests = append(requests, *arkReq, *cpReq)
	}
	return requests, nil
}

// EmulateOnchainTx runs every emulator packet script on a plain Bitcoin PSBT and returns one request per entry.
func (s *service) EmulateOnchainTx(ctx context.Context, tx OnchainTx) ([]SignRequest, error) {
	ptx := tx.Tx
	txid, scripts, err := txScripts(ptx, onchainTxError)
	if err != nil {
		return nil, err
	}
	evaluated, err := s.evaluatedTx(ptx)
	if err != nil {
		return nil, onchainTxError(txid, err)
	}
	if len(scripts) == 0 {
		return nil, nil
	}

	prevOutFetcher, err := prevOutFetcherForOnchainTx(ptx)
	if err != nil {
		return nil, onchainTxError(txid, fmt.Errorf("failed to create prevout fetcher: %w", err))
	}

	opts := s.executeOptions()

	requests := make([]SignRequest, 0, len(scripts))
	for _, rs := range scripts {
		inputIndex, script := rs.vin, rs.script
		logger := log.WithFields(log.Fields{"txid": ptx.UnsignedTx.TxID(), "input_index": inputIndex})
		logger.Debugf("executing arkade script: %x", script.Script())
		if err := script.Execute(
			evaluated,
			prevOutFetcher,
			inputIndex,
			opts...,
		); err != nil {
			return nil, onchainTxError(txid, fmt.Errorf("input %d: %w", inputIndex, err))
		}
		logger.Debugf("execution of %x succeeded", script.Script())

		req, err := newSignRequest(ptx, inputIndex, script)
		if err != nil {
			return nil, onchainTxError(txid, fmt.Errorf("cannot request signature for input %d: %w", inputIndex, err))
		}
		requests = append(requests, *req)
	}
	return requests, nil
}

// EmulateBatchRegistration runs every emulator packet script on an unsigned proof, before its registration.
func (s *service) EmulateBatchRegistration(
	ctx context.Context, registration Proof, data OffchainData,
) ([]SignRequest, error) {
	ptx := &registration.Proof.Packet
	txid, scripts, err := txScripts(ptx, batchRegistrationError)
	if err != nil {
		return nil, err
	}
	evaluated, err := s.evaluatedTx(ptx)
	if err != nil {
		return nil, batchRegistrationError(txid, err)
	}
	if len(scripts) == 0 {
		return nil, nil
	}

	prevOutFetcher, err := prevOutFetcherForProof(ptx)
	if err != nil {
		return nil, batchRegistrationError(txid, fmt.Errorf("failed to create prevout fetcher: %w", err))
	}

	// input 0 is approved through input 1, whose script it carries
	scripts = slices.DeleteFunc(scripts, func(rs packetScript) bool { return rs.vin == 0 })
	if len(scripts) == 0 {
		return nil, batchRegistrationError(txid, fmt.Errorf("no input to execute"))
	}

	opts := s.executeOptions()

	requests := make([]SignRequest, 0, len(scripts)+1)
	for _, rs := range scripts {
		inputIndex, script := rs.vin, rs.script
		outpoint := ptx.UnsignedTx.TxIn[inputIndex].PreviousOutPoint
		expiry, err := expiryForScript(script.Script(), outpoint, data.VtxoExpiries)
		if err != nil {
			return nil, batchRegistrationError(txid, fmt.Errorf("input %d: expiry: %w", inputIndex, err))
		}

		if err := script.Execute(
			evaluated,
			prevOutFetcher,
			inputIndex,
			append(opts, arkade.WithIntentMessage(registration.Message), arkade.WithExpiry(expiry))...,
		); err != nil {
			log.WithError(err).WithFields(log.Fields{"proof_txid": ptx.UnsignedTx.TxID(), "input_index": inputIndex}).Error("arkade script execution failed")
			return nil, batchRegistrationError(txid, fmt.Errorf("input %d: %w", inputIndex, err))
		}

		req, err := newSignRequest(ptx, inputIndex, script)
		if err != nil {
			return nil, batchRegistrationError(txid, fmt.Errorf("cannot request signature for input %d: %w", inputIndex, err))
		}
		requests = append(requests, *req)

		// if input index 1 is valid, the proof message input (index 0) is approved with it
		if inputIndex == 1 {
			// the message input is signed with input 1's script hash, so it must
			// really carry input 1's script: the vm never executes input 0 on its
			// own, nothing else would bind the signature to the executed script
			if !bytes.Equal(
				ptx.Inputs[0].WitnessUtxo.PkScript, ptx.Inputs[1].WitnessUtxo.PkScript,
			) {
				return nil, batchRegistrationError(txid, fmt.Errorf("message input script does not match input 1 script"))
			}

			msgReq, err := newSignRequest(ptx, 0, script)
			if err != nil {
				return nil, batchRegistrationError(txid, fmt.Errorf("cannot request signature for message input: %w", err))
			}
			requests = append(requests, *msgReq)
		}
	}
	return requests, nil
}

// EmulateBatchFinalization executes no script: the proofs were executed at registration.
// It returns one request per forfeit or commitment input spending a vtxo approved
// by a signed proof input, whose ClosurePubKeys are the keys that signed the proof.
// A forfeit spending no approved vtxo gets no request.
func (s *service) EmulateBatchFinalization(
	ctx context.Context, finalization BatchFinalization,
) ([]SignRequest, error) {
	approved := make(map[wire.OutPoint]approvedInput)
	for i := range finalization.Proofs {
		proof := &finalization.Proofs[i].Proof.Packet
		inputs, err := approvedInputs(proof)
		if err == nil && len(inputs) > 0 {
			// the signer status may have changed since the proof was evaluated
			_, err = arkade.ProjectSignerUpgrades(proof, s.signerStatus)
		}
		if err != nil {
			return nil, batchFinalizationError("proof", proof.UnsignedTx.TxID(), fmt.Errorf("proof %d: %w", i, err))
		}
		for outpoint, input := range inputs {
			approved[outpoint] = input
		}
	}
	if len(approved) == 0 {
		return nil, nil
	}

	txs := finalization.Forfeits
	if finalization.CommitmentTx != nil {
		txs = append(slices.Clone(txs), finalization.CommitmentTx)
	}
	requests := make([]SignRequest, 0, len(approved))
	for txIndex, ptx := range txs {
		role := "forfeit"
		if txIndex >= len(finalization.Forfeits) {
			role = "commitment"
		}
		for inputIndex, input := range ptx.UnsignedTx.TxIn {
			outpoint := input.PreviousOutPoint
			a, ok := approved[outpoint]
			if !ok {
				continue
			}
			if arkade.HasSignerUpgradeField(ptx) {
				return nil, batchFinalizationError(role, ptx.UnsignedTx.TxID(), errUnevaluatedSignerUpgrade)
			}
			if err := a.validateInput(ptx, inputIndex, outpoint); err != nil {
				return nil, batchFinalizationError(role, ptx.UnsignedTx.TxID(), err)
			}
			req, err := newSignRequest(ptx, inputIndex, a.script)
			if err != nil {
				err = fmt.Errorf("cannot request signature for input %d: %w", inputIndex, err)
				return nil, batchFinalizationError(role, ptx.UnsignedTx.TxID(), err)
			}
			req.ClosurePubKeys = a.signers
			requests = append(requests, *req)
			// a vtxo is forfeited once
			delete(approved, outpoint)
		}
	}
	return requests, nil
}

// errUnevaluatedSignerUpgrade rejects signer upgrades on transactions whose
// outputs no covenant observes, which would otherwise be silently ignored.
var errUnevaluatedSignerUpgrade = errors.New("signer upgrades apply only to transactions whose covenants are evaluated")

// evaluatedTx returns the transaction the covenants of ptx execute on, see
// arkade.ProjectSignerUpgrades. Signatures and errors keep the actual txid.
func (s *service) evaluatedTx(ptx *psbt.Packet) (*wire.MsgTx, error) {
	tx, err := arkade.ProjectSignerUpgrades(ptx, s.signerStatus)
	if err == nil && tx != ptx.UnsignedTx {
		log.WithField("txid", ptx.UnsignedTx.TxID()).Debugf("covenants evaluate signer upgraded tx %s", tx.TxID())
	}
	return tx, err
}

func (s *service) executeOptions() []arkade.ExecuteOption {
	budget := arkade.NewComputeBudgetWithLimits(arkade.AggregateComputeLimits(s.computeLimits))
	return []arkade.ExecuteOption{
		arkade.WithExactComputeLimits(s.computeLimits),
		arkade.WithComputeBudget(budget),
		arkade.WithTxCache(arkade.NewTxCache()),
	}
}
