# Receipts, logs, fee history and system transactions of #115 for sealed blocks

- Work item / component: RE-012, issue #11361, `evm_rpc` and `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `a928db3458`. The four blocks are those of
  [RE-012-i11361-block-seal](../RE-012-i11361-block-seal/README.md); the interpreters are those of
  [RE-011-i3922-get-logs-scan](../RE-011-i3922-get-logs-scan/README.md),
  [RE-011-node115-fee-history-whole-future](../RE-011-node115-fee-history-whole-future/README.md) and
  [RE-011-i3922-system-tx-builder-115](../RE-011-i3922-system-tx-builder-115/README.md).
- Acceptance criterion: fee history, logs, block receipts, single receipts and system transactions of blocks that
  `hl-node` executed are the bytes of #115, before and after a restart, with range and missing-block boundaries.

The older packets ran each function on inputs laid out by hand. Here one chain of blocks, whose envelopes and header
the target itself made, goes through all of them, and `hl-node` answers the same requests over loopback HTTP.

## Observations

The functions are interpreted from the ELF bytes, which are read as data and never executed.

1. **Receipts.** `0x171f7e0` and the writer `0x299db20` for all 151 transactions. The block receipts are the same
   objects in order.
2. **Logs.** The whole poll `0x2a2cb70` with the blooms of the sealed headers and the list writer `0x25bd2a0` for eleven
   filters. A range that reaches block 5, which does not exist, is `-32602 invalid block range`.
3. **Fee history.** The whole future `0x2a1fd20` and its writer `0x22e0850` for eight requests. **Every sealed header has
   blob gas used 0 and excess blob gas 0, both present.** So `baseFeePerBlobGas` is `0x1` for each block and for the
   next one, not `0x0`, which is the value for an absent field. Five blocks up to block 4 are refused with tag 9.
4. **System transactions.** `0x232dff0` for three rows in block 2: a transfer without input, a token contract at
   index 42, and an explicit sender.

## Implementation

`hl-node` gave `baseFeePerBlobGas` `0x0`: its stored header had no blob fields. `StoredEvmBlock::fee_fields` and
`to_rpc_block` in [evm_blocks.rs](../../../src/hl-node/src/evm_blocks.rs) now give both with the value 0. Everything else
was equal at the first comparison.

## Checks

`python3 -B verify.py` prints `observations.txt`, compares `vectors.json` and rejects seven one-byte changes to the
target. [evm_block_seal.rs](../../../src/hl-node/tests/evm_block_seal.rs) compares the whole replies as text, then again from
the restored checkpoint. `controls.sh` rejects seven faults in the Rust code. Results are in `offline.log`.

## Limitations

- Served, not interpreted: what the older packets serve (allocator, memory copies, sender recovery `0x1756b90`, archive
  reads, clock), and the text of a double (`0x5d0e4c0`), which uses vector instructions the interpreter does not
  know. The ratios in the vectors have shortest digits without an exponent.
- The gas amounts are those `hl-node` charges. The chain parameters of the next base fee are denominator 8 and
  elasticity 2, as [RE-011-node115-fee-history-base-fee-params](../RE-011-node115-fee-history-base-fee-params/README.md)
  found them.
- The error text for tag 9 in the fee history is that of the log scan, where the target's converter wrote it.
- Nothing in `hl-node` records system transactions during execution yet; the test records them.
- The range limiter `0x2502740` of long log ranges is not reconstructed.
- No byte window and no progress gate.
