# Emulator

[![Go version](https://img.shields.io/github/go-mod/go-version/arkade-os/emulator?filename=go.mod)](go.mod)
[![test](https://github.com/arkade-os/emulator/actions/workflows/test.yaml/badge.svg)](https://github.com/arkade-os/emulator/actions/workflows/test.yaml)
[![quality](https://github.com/arkade-os/emulator/actions/workflows/quality.yaml/badge.svg)](https://github.com/arkade-os/emulator/actions/workflows/quality.yaml)
[![Trivy Security Scan](https://github.com/arkade-os/emulator/actions/workflows/trivy.yaml/badge.svg)](https://github.com/arkade-os/emulator/actions/workflows/trivy.yaml)

> **Alpha — available on testnet.** The Emulator is production-ready for experimentation and integration testing; protocol details may still change before mainnet.

The Emulator is the signing service that powers the **Arkade VM** — the programmable layer that extends Bitcoin into a full financial application platform.

Bitcoin already has a virtual machine: **Bitcoin Script** operating over **UTXOs**. What it lacks is the ability to introspect transactions, enforce output constraints, reason about assets, or read off-chain attested facts. The Emulator fills that gap by running **Arkade Script** — an extended covenant language — before co-signing every spend. The result is a second VM layer that shares Bitcoin's security model and UTXO graph but adds:

- **VTXOs** — Virtual Transaction Outputs: off-chain UTXOs that batch-settle on Bitcoin L1
- **Assets** — native fungible and non-fungible tokens with conservation enforced by script
- **Arkade Script** — ~50 additional opcodes for transaction introspection, asset flows, cryptography, and off-chain time

---

## What the Arkade VM enables

The combination of Bitcoin Script + UTXO and Arkade Script + VTXO + Assets makes a broad class of financial applications possible natively on Bitcoin, without a bridge or an issuer.

*Collateralized positions and stablecoins* — BTC-collateralized USD claims with per-second oracle-attested funding, non-interactive offer/take flows, and a unilateral L1 exit at any time.

*Options and structured products* — physically-settled calls and puts, pooled covered-call writing vaults where LP shares accrue premium per epoch, capped synthetics with margin (not full notional) so the position can never go underwater, and range vaults for hedging mining revenue.

*Fixed income and lending* — fixed-rate fixed-maturity bonds self-issued as credit/debit token pairs and traded on an order book; variable-rate lending pools with continuous per-second accrual; covenant-guaranteed health floors that make credit tokens genuinely fungible regardless of which vault backs them.

*Perpetual derivatives* — order-book-style perpetual DEX with partial order fills, per-second funding settlement, and permissionless liquidation.

*Payments* — credit-card-style authorize-and-capture with covenant-enforced fee splits, and subscription pull payments where the coin stays customer-spendable at all times while the covenant carves out a bounded periodic merchant allowance.

*Cross-chain bridging* — attested k-of-n quorum mints, and trustless SPV bridging that verifies a Bitcoin deposit entirely on-chain via Merkle proof and PoW header chain before minting — no custodian quorum needed.

*Asset primitives* — authority-gated fungible token issuance with lockable supply, non-fungible assets with collection-controlled mint/transfer/burn, and N-of-M oracle-quorum token minting.

---

## How it works

### The dual VM model

Every Arkade VTXO is a Taproot output. Its tapscript tree contains two kinds of leaves:

- **Tapscript leaves** — standard Bitcoin Script, executable by miners on L1. This includes the unilateral exit leaf (CSV) that every contract carries: users can always exit to L1 without the Emulator's cooperation.
- **Covenant leaves** — Arkade Script, executed by the Emulator before it co-signs. These leaves enforce the output constraints, asset flows, oracle checks, and timing conditions that make financial contracts possible.

A contract output's spending key is a 2-of-2 multisig: `(arkd_signer, emulator_tweaked_key)`. Neither can spend alone. The Emulator will only co-sign once its covenant script passes.

### Key derivation

The emulator's base public key is available from `GET /v1/info`. Before embedding it in a VTXO tapscript, the caller tweaks it with the Arkade Script hash:

```
tweaked_key = emulator_key + tagged_hash("ArkScriptHash", arkade_script) * G
```

The helper `ComputeArkadeScriptPublicKey` in [`pkg/arkade/tweak.go`](pkg/arkade/tweak.go) performs this derivation. The tweak binds the key to the specific script: a different script produces a different key, so it is impossible to present a substitute script at signing time.

### Emulator Packet

The Arkade Script bytecode (and any runtime witness arguments) are revealed to the emulator via an **Emulator Packet** — a TLV record of type `0x01` carried inside an `OP_RETURN` ARK extension output. The extension starts with magic bytes `ARK` (`0x41524b`) and can contain multiple packet types in a single output.

When the emulator receives a transaction, it:
1. Finds the emulator packet in the `OP_RETURN` extension.
2. For each listed input, executes the supplied Arkade Script against the transaction.
3. Signs only if all scripts succeed.

### Native VTXO delegation via OP_TUNNEL

Renewing a VTXO through every Arkade batch settlement without the owner — permanent delegation — is expressed with `OP_TUNNEL`:

```
<output_index> <flags> 0 OP_TUNNEL
```

`OP_TUNNEL` succeeds when the output at `output_index` preserves the fields of the current input selected by `flags` (`1` scriptPubKey, `2` value, `4` assets — combinable). The trailing `0` specifies no asset exceptions. See the [opcode table](#transaction-introspection-transaction) for the full stack signature.

### Arkade Script examples

- [`test/htlc_test.go`](test/htlc_test.go) — **Non-interactive HTLC.** A 2-of-2 (`arkd` + emulator-tweaked) VTXO with a claim path gated by HASH160(preimage) and a refund path gated by absolute timelock. Neither the receiver nor the sender ever signs — an arkade covenant enforcing destination + amount replaces both their signatures.
- [`test/delegate_test.go`](test/delegate_test.go) — **Non-interactive delegate.** A 2-of-2 (`arkd` + emulator-tweaked) VTXO refreshed through batch settlement by any solver, with a CSV exit leaf reserved for the user. The arkade covenant uses `OP_TUNNEL` to preserve the input's scriptPubKey + value on the output paired with its input index (output i-1, so equal VTXOs cannot share one output) and is gated to intent-proof transactions (`OP_INSPECTVERSION` == 2) so it cannot be drained via off-chain self-send loops.

---

## API

### GetInfo

Returns service metadata including the signer's public key. The public key must be tweaked with the Arkade script hash before being used in a VTXO tapscript.

**Endpoint**: `GET /v1/info`

**Response**:
```json
{
  "version": "0.0.1",
  "signerPubkey": "compressed_current_public_key",
  "deprecatedSignerPubkeys": ["compressed_deprecated_public_key"]
}
```

---

### SubmitTx

Validates and signs the Arkade transaction inputs owned by this emulator, and signs their matching checkpoint transactions. Arkade scripts are executed only on the Arkade transaction, not on checkpoints.

If this emulator is the last required non-`arkd` signer for all owned inputs matched by the emulator packet, each checkpoint PSBT must already include any other required non-`arkd` signatures; otherwise the request fails. In that case, the emulator submits the signed transaction set to `arkd`, merges `arkd`'s checkpoint signatures, finalizes the transaction, and returns the finalized Arkade PSBT plus updated checkpoint PSBTs. Otherwise it returns only this emulator's added signatures without calling `arkd`.

**Endpoint**: `POST /v1/tx`

**Request**:
```json
{
  "arkTx": "base64_encoded_psbt",
  "checkpointTxs": ["base64_encoded_checkpoint_psbt1", "..."]
}
```

**Response**:
```json
{
  "signedArkTx": "base64_encoded_signed_psbt",
  "signedCheckpointTxs": ["base64_encoded_signed_checkpoint_psbt1", "..."]
}
```

`signedArkTx` may be either partially signed or finalized, depending on whether this emulator is the last required non-`arkd` signer for all owned inputs matched by the emulator packet.

---

### SubmitIntent

Signs an intent proof after validating the intent message and executing Arkade scripts on the proof transaction. Accepts any arkd intent message type (`register`, `delete`, `get-pending-tx`, `estimate-intent-fee`, `get-intent`, `get-data`), so contract VTXOs can authenticate every intent-based operation, not just registration.

**Endpoint**: `POST /v1/intent`

**Request**:
```json
{
  "intent": {
    "proof": "base64_encoded_psbt",
    "message": "base64_encoded_intent_message"
  }
}
```

**Response**:
```json
{
  "signedProof": "base64_encoded_signed_psbt"
}
```

---

### SubmitFinalization

Conditionally signs forfeit and/or boarding inputs during batch finalization. Only signs if the signer's signature is found in the intent proof. The connector tree is used to verify the forfeits are part of a real batch session.

**Endpoint**: `POST /v1/finalization`

**Request**:
```json
{
  "signedIntent": {
    "proof": "base64_encoded_signed_psbt",
    "message": "base64_encoded_intent_message"
  },
  "forfeits": ["base64_encoded_forfeit_psbt1", "..."],
  "connectorTree": [
    {
      "txid": "transaction_id",
      "tx": "base64_encoded_transaction",
      "children": {
        "0": "child_txid_1",
        "1": "child_txid_2"
      }
    }
  ],
  "commitmentTx": "base64_encoded_psbt"
}
```

**Response**:
```json
{
  "signedForfeits": ["base64_encoded_signed_forfeit_psbt1", "..."],
  "signedCommitmentTx": "base64_encoded_signed_psbt"
}
```

---

### SubmitOnchainTx

Validates and signs the inputs of a plain Bitcoin transaction whose tapscripts contain the emulator's tweaked key (e.g. a VTXO unrolled on-chain). Each input may carry an optional `PrevoutTxField` PSBT unknown field (key `"prevouttx"`) holding the raw previous transaction, required only by Arkade opcodes that introspect it.

**Endpoint**: `POST /v1/onchain-tx`

**Request**:
```json
{
  "tx": "base64_encoded_psbt"
}
```

**Response**:
```json
{
  "signedTx": "base64_encoded_signed_psbt"
}
```

---

## Emulator Packet

The Emulator Packet is the data structure that reveals which inputs of a transaction must be checked by the emulator, the Arkade script bytecode to execute for each, and any witness arguments the script consumes. It lives inside an [ARK extension](https://github.com/arkade-os/arkd/tree/master/pkg/ark-lib/extension) — an OP_RETURN output whose payload starts with the magic prefix `ARK` (`0x41 0x52 0x4b`) followed by a sequence of `(type, length, value)` packets. The emulator packet has type byte `0x01` and shares the envelope with other ARK packets (e.g. the asset packet, type `0x00`); a single OP_RETURN can carry both, and helpers like [`addEmulatorPacket`](test/utils_test.go) merge the emulator packet into an existing extension when one is already present.

The packet content (the value side of the outer TLV) has the following layout — `varint` denotes a Bitcoin-style compact size integer:

| Field | Type | Notes |
|-------|------|-------|
| `entry_count` | varint | Number of entries. Must be `>= 1` and `<= 1000`. |
| `entry[0..entry_count]` | per-entry block (below) | Repeated `entry_count` times. |

Each entry block is:

| Field | Type | Notes |
|-------|------|-------|
| `vin` | u16 LE | Input index this entry applies to. Must be unique across the packet. |
| `script_len` | varint | Length of `script` in bytes. Must be `>= 1` and `<= 10_000`. |
| `script` | bytes | Arkade Script bytecode. |
| `witness_len` | varint | Length of the encoded `witness` blob in bytes. Must be `<= 1_000_000`. |
| `witness` | bytes | Witness blob (see below). May be empty (`witness_len = 0`). |

The `witness` blob is encoded with `psbt.WriteTxWitness` / `txutils.ReadTxWitness`, **not** raw Bitcoin wire-format witness. Concretely, the blob is `varint(num_items)` followed by `varint(item_len) + item_bytes` for each stack item.

The serialized packet is the value of an outer TLV record `(0x01, varint(content_len), content)` written into the ARK extension, which itself is wrapped in an OP_RETURN output. The encoder bypasses `txscript.ScriptBuilder`'s 520-byte data push cap so the OP_RETURN can hold the full extension regardless of size.

### Validation rules

`Validate()` enforces, and any non-Go decoder must enforce:

- `1 <= entry_count <= 1000`
- For every entry: `1 <= len(script) <= 10_000`, `len(witness_blob) <= 1_000_000`
- `vin` is unique across the packet (one entry per vin, never two)
- No trailing bytes after the last entry

### Consensus relevance

The Arkade opcodes `OP_INSPECTPACKET` (`0xf4`) and `OP_INSPECTINPUTPACKET` (`0xf5`) read the raw packet bytes for a given type from the current transaction or a previous Arkade transaction's extension. Any Arkade script that uses these opcodes is sensitive to the exact serialized form of the packet — i.e. the wire format above is part of the consensus surface for those scripts, and changes to it must be treated as a protocol change.

---

## Configuration

The service can be configured using environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `EMULATOR_SECRET_KEY` | Private key for signing (hex encoded) | Required |
| `EMULATOR_DEPRECATED_KEYS` | Comma-separated deprecated private keys (hex encoded) still accepted for signing. Empty means none. CSV is strict: leading commas, trailing commas, empty entries, whitespace, duplicates, and the current key are rejected. | Empty |
| `EMULATOR_DEPRECATED_KEYS_VALID_UNTIL` | RFC3339 timestamp after which `EMULATOR_DEPRECATED_KEYS` stop being accepted for both fresh signing and finalization. Empty means deprecated keys remain valid indefinitely. | Empty |
| `EMULATOR_PORT` | Server port (gRPC + HTTP REST gateway) | 7073 |
| `EMULATOR_LOG_LEVEL` | Log level (0-6) | 4 (Debug) |
| `EMULATOR_ARKD_URL` | URL of the `arkd` instance used for attempted finalization in [`SubmitTx`](#submittx) | Required |
| `EMULATOR_ARKD_INDEXER_URL` | URL of the `arkd` indexer used to verify commitment txs in [`SubmitFinalization`](#submitfinalization) | `EMULATOR_ARKD_URL` |
| `EMULATOR_COMPUTE_LIMITS` | Comma-separated `OPCODE=limit` overrides for per-input opcode execution caps, for example `OP_ECPAIRING=8,OP_MODEXP=128`. Overrides are applied on top of defaults; use an empty value such as `OP_ECADD=` to remove a default cap. | Default compute limits |

---

## Development

### Prerequisites

- Go 1.26+
- Docker and Docker Compose
- Buf CLI (for protocol buffer generation)
- [Nigiri](https://nigiri.vulpem.com) (for integration testing)

### Building

```bash
# Generate protocol buffer stubs
make proto

# Build the application
make build
```

### Running

```bash
# Run with development configuration
make run
```

### Testing

```bash
# Run unit tests
make test

# Run docker regtest environment
nigiri start
make docker-run

# Run integration tests
make integrationtest
```

---

## Supported Opcodes

The following opcodes are supported by the Arkade script engine. They extend Bitcoin Script with additional introspection, data manipulation, and cryptographic operations.
The `readme-sync` workflow validates the autogenerated table below on every PR and merge to `master`. Regenerate it with `go run ./cmd/readme-sync --write`.

<!-- BEGIN:SUPPORTED_OPCODES_AUTOGENERATED -->
> This table is auto-generated from `pkg/arkade/opcode.go` by `go run ./cmd/readme-sync --write`.

| Word | Opcode | Hex | Category |
|------|--------|-----|----------|
| OP_CAT | 126 | 0x7e | Data Manipulation |
| OP_SUBSTR | 127 | 0x7f | Data Manipulation |
| OP_LEFT | 128 | 0x80 | Data Manipulation |
| OP_RIGHT | 129 | 0x81 | Data Manipulation |
| OP_INVERT | 131 | 0x83 | Bitwise Logic |
| OP_AND | 132 | 0x84 | Bitwise Logic |
| OP_OR | 133 | 0x85 | Bitwise Logic |
| OP_XOR | 134 | 0x86 | Bitwise Logic |
| OP_2MUL | 141 | 0x8d | Arithmetic |
| OP_2DIV | 142 | 0x8e | Arithmetic |
| OP_MUL | 149 | 0x95 | Arithmetic |
| OP_DIV | 150 | 0x96 | Arithmetic |
| OP_MOD | 151 | 0x97 | Arithmetic |
| OP_LSHIFT | 152 | 0x98 | Arithmetic |
| OP_RSHIFT | 153 | 0x99 | Arithmetic |
| OP_MERKLEBRANCHVERIFY | 179 | 0xb3 | Cryptography |
| OP_SHA256INITIALIZE | 196 | 0xc4 | SHA256 Streaming Operations |
| OP_SHA256UPDATE | 197 | 0xc5 | SHA256 Streaming Operations |
| OP_SHA256FINALIZE | 198 | 0xc6 | SHA256 Streaming Operations |
| OP_INSPECTINPUTOUTPOINT | 199 | 0xc7 | Transaction Introspection (Inputs) |
| OP_INSPECTINPUTARKADESCRIPTHASH | 200 | 0xc8 | Transaction Introspection (Inputs) |
| OP_INSPECTINPUTVALUE | 201 | 0xc9 | Transaction Introspection (Inputs) |
| OP_INSPECTINPUTSCRIPTPUBKEY | 202 | 0xca | Transaction Introspection (Inputs) |
| OP_INSPECTINPUTSEQUENCE | 203 | 0xcb | Transaction Introspection (Inputs) |
| OP_CHECKSIGFROMSTACK | 204 | 0xcc | Cryptography |
| OP_PUSHCURRENTINPUTINDEX | 205 | 0xcd | Transaction Introspection (Inputs) |
| OP_INSPECTINPUTARKADEWITNESSHASH | 206 | 0xce | Transaction Introspection (Inputs) |
| OP_INSPECTOUTPUTVALUE | 207 | 0xcf | Transaction Introspection (Outputs) |
| OP_INSPECTOUTPUTSCRIPTPUBKEY | 209 | 0xd1 | Transaction Introspection (Outputs) |
| OP_INSPECTVERSION | 210 | 0xd2 | Transaction Introspection (Transaction) |
| OP_INSPECTLOCKTIME | 211 | 0xd3 | Transaction Introspection (Transaction) |
| OP_INSPECTNUMINPUTS | 212 | 0xd4 | Transaction Introspection (Transaction) |
| OP_INSPECTNUMOUTPUTS | 213 | 0xd5 | Transaction Introspection (Transaction) |
| OP_TXWEIGHT | 214 | 0xd6 | Transaction Introspection (Transaction) |
| OP_NUM2BIN | 215 | 0xd7 | Arithmetic |
| OP_BIN2NUM | 216 | 0xd8 | Arithmetic |
| OP_ECMULSCALARVERIFY | 227 | 0xe3 | Elliptic Curve Operations |
| OP_TWEAKVERIFY | 228 | 0xe4 | Elliptic Curve Operations |
| OP_INSPECTNUMASSETGROUPS | 229 | 0xe5 | Asset Introspection |
| OP_INSPECTASSETGROUPASSETID | 230 | 0xe6 | Asset Introspection |
| OP_INSPECTASSETGROUPCTRL | 231 | 0xe7 | Asset Introspection |
| OP_FINDASSETGROUPBYASSETID | 232 | 0xe8 | Asset Introspection |
| OP_INSPECTASSETGROUPMETADATAHASH | 233 | 0xe9 | Asset Introspection |
| OP_INSPECTASSETGROUPNUM | 234 | 0xea | Asset Introspection |
| OP_INSPECTASSETGROUP | 235 | 0xeb | Asset Introspection |
| OP_INSPECTASSETGROUPSUM | 236 | 0xec | Asset Introspection |
| OP_INSPECTOUTASSETCOUNT | 237 | 0xed | Asset Introspection |
| OP_INSPECTOUTASSETAT | 238 | 0xee | Asset Introspection |
| OP_INSPECTOUTASSETLOOKUP | 239 | 0xef | Asset Introspection |
| OP_INSPECTINASSETCOUNT | 240 | 0xf0 | Asset Introspection |
| OP_INSPECTINASSETAT | 241 | 0xf1 | Asset Introspection |
| OP_INSPECTINASSETLOOKUP | 242 | 0xf2 | Asset Introspection |
| OP_TXID | 243 | 0xf3 | Transaction Introspection (Transaction) |
| OP_INSPECTPACKET | 244 | 0xf4 | Packet Introspection |
| OP_INSPECTINPUTPACKET | 245 | 0xf5 | Packet Introspection |
<!-- END:SUPPORTED_OPCODES_AUTOGENERATED -->

### Sighash (non-standard)

The Arkade VM's `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD`, and `OP_SIGHASH` operate on a **non-standard tapscript signature hash**, not BIP342. Two deliberate departures from BIP342:

1. **Witness blobs are masked out of `sha_outputs`.** When `sha_outputs` (or the per-output digest used by `SIGHASH_SINGLE`) is computed, every entry of every Emulator Packet is rewritten with `witness_len = 0` and the witness bytes dropped. Script bytes, `vin`, entry count, co-located ARK packets (e.g. the asset packet), and every non-extension output continue to flow into the digest unchanged. This lets a script be signed before any party has supplied runtime witness arguments, and lets witness arguments be re-supplied per spend attempt without invalidating signatures.
2. **The final BIP-340 tag is `"ArkadeTapSighash"`**, not BIP342's `"TapSighash"`. The two digest domains are therefore disjoint: a signature valid under one CANNOT pass verification under the other, even when the underlying message bytes happen to match.

The Bitcoin-level signatures that the emulator itself produces on PSBT `TaprootScriptSpendSig` entries are unaffected — those remain standard BIP342, computed via `txscript.CalcTapscriptSignaturehash` with the `"TapSighash"` tag. Only signatures verified *inside* the Arkade VM use the non-standard digest.

### Transaction Introspection (Inputs)

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTINPUTOUTPOINT | 199 | 0xc7 | index | txid index | Pushes the transaction ID (32 bytes) and output index (scriptNum) of the input at the given index onto the stack. |
| OP_INSPECTINPUTARKADESCRIPTHASH | 200 | 0xc8 | index | script_hash | Pushes the 32-byte Arkade script hash (`tagged_hash("ArkScriptHash", script)`) of the EmulatorEntry for the input at the given index. This is the same hash used as the tweak scalar in `ComputeArkadeScriptPublicKey`. Fails if no entry exists. |
| OP_INSPECTINPUTVALUE | 201 | 0xc9 | index | value | Pushes the satoshi value of the previous output spent by the input at the given index, as a minimally-encoded BigNum. |
| OP_INSPECTINPUTSCRIPTPUBKEY | 202 | 0xca | index | program version | For witness programs: pushes the witness program (2-40 bytes) and segwit version (scriptNum). For non-native segwit: pushes SHA256 hash of scriptPubKey and -1. |
| OP_INSPECTINPUTSEQUENCE | 203 | 0xcb | index | sequence | Pushes the sequence number of the input at the given index as a minimally-encoded BigNum. |
| OP_PUSHCURRENTINPUTINDEX | 205 | 0xcd | Nothing | index | Pushes the current input index (scriptNum) being evaluated onto the stack. |
| OP_INSPECTINPUTARKADEWITNESSHASH | 206 | 0xce | index | witness_hash | Pushes the 32-byte Arkade witness hash (`tagged_hash("ArkWitnessHash", witness)`) of the EmulatorEntry for the input at the given index. Pushes 32 zero bytes if witness is empty. Fails if no entry exists. |

### Transaction Introspection (Outputs)

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTOUTPUTVALUE | 207 | 0xcf | index | value | Pushes the satoshi value of the output at the given index, as a minimally-encoded BigNum. |
| OP_INSPECTOUTPUTSCRIPTPUBKEY | 209 | 0xd1 | index | program version | For witness programs: pushes the witness program (2-40 bytes) and segwit version (scriptNum). For non-native segwit: pushes SHA256 hash of scriptPubKey and -1. |

### Transaction Introspection (Transaction)

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTVERSION | 210 | 0xd2 | Nothing | version | Pushes the transaction version as a minimally-encoded BigNum. |
| OP_INSPECTLOCKTIME | 211 | 0xd3 | Nothing | locktime | Pushes the transaction locktime as a minimally-encoded BigNum. |
| OP_INSPECTNUMINPUTS | 212 | 0xd4 | Nothing | numInputs | Pushes the number of inputs in the transaction (scriptNum) onto the stack. |
| OP_INSPECTNUMOUTPUTS | 213 | 0xd5 | Nothing | numOutputs | Pushes the number of outputs in the transaction (scriptNum) onto the stack. |
| OP_TXWEIGHT | 214 | 0xd6 | Nothing | weight | Pushes the transaction weight as a minimally-encoded BigNum. Weight is calculated as `SerializeSizeStripped() * 4`. |
| OP_TXID | 243 | 0xf3 | Nothing | txid | Pushes the current transaction hash (32 bytes) onto the stack. |
| OP_SIGHASH | 246 | 0xf6 | hashType | sighash | Pops a sighash flag and pushes the 32-byte [Arkade tapscript signature hash](#sighash-non-standard) of the currently executing input under that flag. The pushed digest is identical to the message `OP_CHECKSIG` verifies in the same context, but it is **not** the BIP342 digest — see the Sighash section above. The flag must be a minimally encoded scriptNum in `[0,255]` and one of `{0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83}`; `SIGHASH_SINGLE` additionally requires a matching output at the input's index. |
| OP_TUNNEL | 247 | 0xf7 | output_index flags [asset_txid asset_gidx]... exception_count | True/fail | Requires the selected output to preserve fields from the current input. `flags` is a bitmask: `1` preserves the logical VTXO scriptPubKey, `2` preserves the directly spent output's value, and `4` preserves input-local asset IDs and amounts. Asset IDs listed before `exception_count` are excluded from the asset check and require flag `4`. Flags must be nonzero and may be combined. |

### Time and VTXO expiry

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_PUSHEXPIRY | 219 | 0xdb | Nothing | expiry | Pushes the current input VTXO's Unix expiry timestamp. The service obtains it from the indexer for `SubmitTx` and `SubmitIntent`. Fails when expiry is unavailable, including in `SubmitOnchainTx`. |
| OP_CHECKTIME | 220 | 0xdc | timestamp | bool | Pops a minimally encoded BigNum Unix timestamp and pushes whether it is less than or equal to the emulator's current Unix time. Negative timestamps fail. A future timestamp pushes false. |

Use `<timestamp> OP_CHECKTIME OP_VERIFY` to enforce a time threshold, or combine the boolean with other conditions. These are emulator-time checks, not Bitcoin block-time checks. For example, `OP_PUSHEXPIRY <seconds> OP_SUB OP_CHECKTIME OP_VERIFY` permits execution starting that many seconds before expiry. `OP_CHECKTIME` replaces the former `OP_CHECKTIMEVERIFY` name and has a boolean result rather than failing on a future timestamp.

### Packet Introspection

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTPACKET | 244 | 0xf4 | packet_type | content 1 (or `<empty>` 0) | Looks up the packet with the given type in the current transaction's extension. On hit: pushes the raw packet content and 1. Not found: pushes an empty byte array and 0. |
| OP_INSPECTINPUTPACKET | 245 | 0xf5 | packet_type input_index | content 1 (or `<empty>` 0) | Looks up the packet with the given type in the ARK extension of the previous Arkade transaction spent by the input at `input_index`. On hit: pushes the raw packet content and 1. Not found: pushes an empty byte array and 0. Fails on negative / out-of-range `input_index`. |
| OP_INSPECTINTENTMESSAGE | 248 | 0xf8 | path | value 1 (or `<empty>` 0) | Reads a field of the canonical intent message bound to the current execution (only set while validating a `SubmitIntent` proof; pushes `<empty>` 0 otherwise). `path` is a dot-separated sequence of lowercase `[a-z_][a-z0-9_]*` keys and non-padded array indexes, e.g. `outpoints.0`; any other syntax (GJSON operators, wildcards) fails. Strings push their raw bytes, integers push a minimally-encoded BigNum, `true` pushes `0x01`, `false` pushes `<empty>`, and objects / arrays push their raw JSON. Missing fields, `null`, and non-integer numbers push `<empty>` 0. Fails if the value exceeds 520 bytes or the number exceeds the BigNum range. |

### Data Manipulation

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_CAT | 126 | 0x7e | x1 x2 | x1\|x2 | Concatenates two byte arrays. |
| OP_SUBSTR | 127 | 0x7f | x n size | x[n:n+size] | Returns a substring of byte array x starting at position n with length size. |
| OP_LEFT | 128 | 0x80 | x n | x[:n] | Returns the first n bytes of byte array x. |
| OP_RIGHT | 129 | 0x81 | x n | x[len(x)-n:] | Returns the last n bytes of byte array x. |

### Bitwise Logic

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INVERT | 131 | 0x83 | x | ~x | Flips all bits in the input (bitwise NOT). |
| OP_AND | 132 | 0x84 | x1 x2 | x1&x2 | Boolean AND between each bit in the inputs. Operands must be the same length. |
| OP_OR | 133 | 0x85 | x1 x2 | x1\|x2 | Boolean OR between each bit in the inputs. Operands must be the same length. |
| OP_XOR | 134 | 0x86 | x1 x2 | x1^x2 | Boolean exclusive OR between each bit in the inputs. Operands must be the same length. |

### Arithmetic

Arithmetic operands and results use the VM's minimally encoded BigNum format and can be up to the maximum script element size. `OP_NUM2BIN` and `OP_BIN2NUM` bridge between BigNum values and fixed-width byte strings.

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_2MUL | 141 | 0x8d | x | x*2 | Multiplies the input by 2. |
| OP_2DIV | 142 | 0x8e | x | x/2 | Divides the input by 2. |
| OP_MUL | 149 | 0x95 | a b | a*b | Multiplies two numbers. |
| OP_DIV | 150 | 0x96 | a b | a/b | Divides a by b. Fails if b is zero. |
| OP_MOD | 151 | 0x97 | a b | a%b | Returns the remainder after dividing a by b. Fails if b is zero. |
| OP_LSHIFT | 152 | 0x98 | x n | x<<n | Logical left shift by n bits. Sign data is discarded. |
| OP_RSHIFT | 153 | 0x99 | x n | x>>n | Logical right shift by n bits. Sign data is discarded. |
| OP_NUM2BIN | 215 | 0xd7 | num size | bytes | Pads a BigNum to exactly size bytes. Fails if the number does not fit or size is negative or greater than the maximum script element size. |
| OP_BIN2NUM | 216 | 0xd8 | bytes | num | Normalizes a byte string into a minimally encoded BigNum. |
| OP_MODEXP | 218 | 0xda | base exp modulus | result | Pushes `base^exp mod modulus` in the canonical range `[0, modulus)`. Each operand is capped at 64 bytes. Fails if `modulus <= 0`, `exp < 0`, or any operand exceeds 64 bytes. For modular inverse over a prime `p`, pass `exp = p-2` (Fermat's little theorem). |

### Cryptography

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_DIGEST | 195 | 0xc3 | data hash_type | hash | Pushes the digest of `data` under the algorithm selected by `hash_type`: `1`=SHA-256, `2`=SHA-1, `3`=RIPEMD-160, `4`=Keccak-256 (legacy/Ethereum, distinct from NIST SHA3), `5`=SHA3-256 (NIST). Any other `hash_type` fails the script. |
| OP_CHECKSIGFROMSTACK | 204 | 0xcc | sig message pubkey | True/false | Verifies a signature against the message and public key popped from the stack. Pushes true for a valid signature or the empty vector for an empty signature. An invalid nonempty signature fails the script. See [signature schemes](#signature-schemes) for encodings. |
| OP_MERKLEBRANCHROOT | 179 | 0xb3 | leaf_tag branch_tag proof leaf_data | computed_root | Computes a Merkle root using BIP-341 tagged hashes. If leaf_tag is empty, leaf_data (32 bytes) is used as a raw hash; otherwise computes `tagged_hash(leaf_tag, leaf_data)`. Walks the proof path with lexicographic sibling ordering. Pushes the 32-byte computed root. Use with `OP_EQUALVERIFY` to verify against an expected root. `OP_MERKLEBRANCHVERIFY` is an alias. |

#### Signature schemes

The Arkade VM's `OP_CHECKSIGFROMSTACK`, `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD` select the signature scheme from the public key encoding.

| Scheme | Public key | Signature |
|--------|------------|-----------|
| Schnorr/secp256k1 | 32-byte x-only key | 64-byte Schnorr signature |
| ECDSA/secp256k1 | `0x10` followed by the 33-byte compressed key | 64-byte compact signature |
| ECDSA/P-256 | `0x11` followed by the 33-byte compressed key | 64-byte compact signature |
| BLS12-381 minimal-pubkey-size | `0x12` followed by the 48-byte compressed G1 key | 96-byte compressed G2 signature |
| BLS12-381 minimal-signature-size | `0x13` followed by the 96-byte compressed G2 key | 48-byte compressed G1 signature |

For `OP_CHECKSIGFROMSTACK`, ECDSA takes a 32-byte digest and BLS takes the message bytes directly. The other three opcodes verify the Arkade sighash and accept an optional nonzero sighash byte after the signature.

BLS uses the single-signature Basic ciphersuites `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` for `0x12` and `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_` for `0x13`. Both reject infinity, noncanonical encodings, and points outside the required subgroups. Each nonempty BLS check consumes one unit of the same compute budget as `OP_ECPAIRING`, in addition to the signature opcode's own budget. That pairing budget defaults to two calls per input.

### Elliptic Curve Operations

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_ECADD | 224 | 0xe0 | x1 y1 x2 y2 curve_id | x3 y3 | Adds two affine points on the selected curve. Coordinates are Arkade BigNums; `(0, 0)` represents the point at infinity. Fails on unsupported `curve_id`, non-minimal BigNums, negative or out-of-field coordinates, and off-curve points. |
| OP_ECMUL | 225 | 0xe1 | x y k curve_id | x2 y2 | Multiplies an affine point by a scalar on the selected curve. `k = 0` returns the point at infinity. Fails on scalars `>=` the group order, off-curve points, and the other validation cases listed for OP_ECADD. |
| OP_ECPAIRING | 226 | 0xe2 | [g1_x g1_y g2_x_c1 g2_x_c0 g2_y_c1 g2_y_c0]... pair_count curve_id | bool | Checks whether the product of 1–16 pairings is the identity in GT. Pushes canonical true (`0x01`) for the identity or canonical false (empty) for a valid non-identity product. Supports BN254 and BLS12-381. Rejects non-minimal BigNums, negative or out-of-field coordinates, off-curve points, and points outside the required subgroups. |
| OP_ECMULSCALARVERIFY | 227 | 0xe3 | k P Q | Nothing/fail | Verifies that Q = k*P on secp256k1 where k is a 32-byte scalar, P is a 33-byte compressed public key, and Q is a compressed public key. Fails if P is not exactly 33 bytes, if k*P is the point at infinity, or if verification fails. |
| OP_TWEAKVERIFY | 228 | 0xe4 | P k Q | Nothing/fail | Verifies that Q = P + k*G where P is a 32-byte X-only internal key, k is a 32-byte big-endian scalar, Q is a 33-byte compressed point, and G is the generator point. Fails if P + k*G is the point at infinity, or if verification fails. |

#### Curve IDs

| Curve ID | Curve | Operations |
|----------|-------|------------|
| 0 | `secp256k1` | addition, scalar multiplication |
| 1 | `secp256r1` (NIST P-256) | addition, scalar multiplication |
| 2 | `alt_bn128` / BN254 | addition, scalar multiplication, pairing |
| 3 | BLS12-381 | addition, scalar multiplication, pairing |

BLS12-381 uses the same affine BigNum stack format. Coordinates may occupy up to 48 bytes and scalars up to 32 bytes. All-zero coordinates represent the point at infinity. Addition checks that both points are on the curve. Scalar multiplication checks G1 subgroup membership, and pairing checks both G1 and G2 subgroup membership.

### SHA256 Streaming Operations

These opcodes allow incremental SHA256 hashing by maintaining hash state on the stack.

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_SHA256INITIALIZE | 196 | 0xc4 | data | state | Initializes a SHA256 context with the given data and pushes the hash state onto the stack. |
| OP_SHA256UPDATE | 197 | 0xc5 | data state | newState | Updates a SHA256 context by adding data to the stream being hashed. Pushes the updated state. |
| OP_SHA256FINALIZE | 198 | 0xc6 | data state | hash | Finalizes a SHA256 hash by adding data and completing padding. Pushes the final 32-byte hash value. |

### Asset Introspection Opcodes

These opcodes provide access to the Arkade Asset V1 packet embedded in the transaction.

An **Asset ID** is the canonical, position-independent identity of an asset. It is represented as two consecutive stack items, `asset_txid asset_gidx`, where `asset_txid` (32 bytes) is the asset's issuance transaction ID and `asset_gidx` is the group index at which the asset was issued (a minimally encoded ScriptNum in `0..65535`). For a fresh issuance the Asset ID is `(this transaction's ID, k)`, where `k` is the group's position in this packet.

`k` is reserved throughout for a **current packet group position** — the index of a group in this transaction's packet. It is distinct from `asset_gidx`: the two coincide only for fresh issuances. Use `OP_FINDASSETGROUPBYASSETID` to convert a canonical Asset ID into the `k` consumed by the structural per-group opcodes.

An intent input's source transaction ID is **not** an Asset ID; it is available through `OP_INSPECTASSETGROUP` and is never emitted or matched by the canonical opcodes.

#### Packet & Groups

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTNUMASSETGROUPS | 229 | 0xe5 | Nothing | K | Returns the number of asset groups in the packet. |
| OP_INSPECTASSETGROUPASSETID | 230 | 0xe6 | k | asset_txid asset_gidx | Returns the canonical Asset ID of packet group k. Fresh groups use this transaction's ID and k. |
| OP_INSPECTASSETGROUPCTRL | 231 | 0xe7 | k | control_asset_txid control_asset_gidx 1, or empty_bytes 0 0 | Returns the canonical Asset ID of the control asset and a success flag, or `empty_bytes 0 0` when absent. References stored by packet group index are resolved to their canonical Asset ID. |
| OP_FINDASSETGROUPBYASSETID | 232 | 0xe8 | asset_txid asset_gidx | k 1, or 0 0 | Converts a canonical Asset ID to its current packet group position k with a success flag, or `0 0` when the Asset ID is not in the packet. |

#### Metadata

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTASSETGROUPMETADATAHASH | 233 | 0xe9 | k | hash32 | Returns the immutable metadata Merkle root (set at genesis). |

#### Per-Group I/O

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTASSETGROUPNUM | 234 | 0xea | k source_u8 | count_u16 or in_u16 out_u16 | Returns count of inputs/outputs. source: 0=inputs, 1=outputs, 2=both. |
| OP_INSPECTASSETGROUP | 235 | 0xeb | k j source_u8 | type_u8 [data...] amount | Returns j-th input/output of group k. source: 0=input, 1=output. Amounts are pushed as BigNums. |
| OP_INSPECTASSETGROUPSUM | 236 | 0xec | k source_u8 | sum or in_sum out_sum | Returns sum of amounts with overflow safety. source: 0=inputs, 1=outputs, 2=both. Amounts are pushed as BigNums. |

**OP_INSPECTASSETGROUP return values by type:**
- LOCAL input (0x01): `type_u8 input_index_u32 amount`
- INTENT input (0x02): `type_u8 txid_32 output_index_u32 amount`
- LOCAL output (0x01): `type_u8 output_index_u32 amount`

#### Cross-Output (Multi-Asset per UTXO)

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTOUTASSETCOUNT | 237 | 0xed | o | n | Returns number of asset entries assigned to output o. |
| OP_INSPECTOUTASSETAT | 238 | 0xee | o t | asset_txid asset_gidx amount | Returns the canonical Asset ID and amount of the t-th asset entry at output o. `asset_gidx` is the issuance group index, directly consumable by OP_INSPECTOUTASSETLOOKUP. Amount is pushed as a BigNum. |
| OP_INSPECTOUTASSETLOOKUP | 239 | 0xef | o asset_txid asset_gidx | amount 1, or 0 0 | Returns the amount of the asset with the given canonical Asset ID at output o and a success flag, or `0 0` when absent. Amount is pushed as a BigNum. |

#### Cross-Input (Packet-Declared)

| Word | Opcode | Hex | Input | Output | Description |
|------|--------|-----|-------|--------|-------------|
| OP_INSPECTINASSETCOUNT | 240 | 0xf0 | i | n | Returns number of assets declared for input i. |
| OP_INSPECTINASSETAT | 241 | 0xf1 | i t | asset_txid asset_gidx amount | Returns the canonical Asset ID and amount of the t-th asset entry declared for input i. `asset_txid` is always the issuance transaction ID, never an intent input's source txid. Amount is pushed as a BigNum. |
| OP_INSPECTINASSETLOOKUP | 242 | 0xf2 | i asset_txid asset_gidx | amount 1, or 0 0 | Returns the declared amount for the asset with the given canonical Asset ID at input i and a success flag, or `0 0` when absent. An intent input's source txid is never accepted as the Asset ID. Amount is pushed as a BigNum. |
