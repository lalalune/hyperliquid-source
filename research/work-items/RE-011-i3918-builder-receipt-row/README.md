# RE-011: the per-transaction receipt row of the node #115 HyperEVM block builders, interpreted

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-builder-log-scan`, which left open how the execution
  result of revm `0x433e7a0` becomes the receipt row pushed before the log scan).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission. The revm 41.0.0 crate source in the
  box's cargo registry (`revm-context-interface-41.0.0/src/result.rs`, SHA-256
  `6d43ba198ad0307a45fcd9194304d38eb4185014ba91476882da22e2b6d5d95e`; revm version from
  `RE-011-i3918-revm-version`) was read for names only; no code is copied.
- Claim status: observation (cited instruction bytes, re-checked by `emulate.py`; interpreted outputs of the
  target's instructions) plus inference (the field and variant names taken from revm 41, and "sender" for the
  per-address key; see below).
- Scope included: the slices `0x29a812c..0x29a84a9` of `0x29a6b90` (FDE `0x29a6b90..0x29a9e57`),
  `0x56034b8..0x560384c` of `0x5601e50` (FDE `..0x5605ed6`) and `0x56074c4..0x5607857` of `0x5605ee0`
  (FDE `..0x5609de8`), run as real code with everything they reach: the per-address map entry `0x2db27d0` /
  `0x4dcb460` and value accessor `0x24221d0` / `0x4da4a90`, the logs collect `0x22ce230` / `0x5ad50f0`, the
  receipt clone `0x23217f0` / `0x5b45760`, the 0x28-byte `Vec` grow `0x5962770` (GOT `0x64e6e40`) and their
  callees. Statically cited: the revm call and its `Err` arm (`0x29a7bb2..0x29a7c10`).
- Scope excluded (stubbed or not run): jemalloc allocate/reallocate/free, libc `memcpy`/`memmove`/`memset`/
  `memcmp`, the `Bytes` vtable drop (`+0x20`); the call just before each slice (`0x2dc89a0` at `0x29a8127`,
  `0x4ddab60` in the other two builders; its argument is a per-transaction-type field of the transaction, not
  interpreted here); state commit, transaction conversion and revm itself. The harness writes the frame
  slots the slice reads. No byte window is added and no gate changes. The binary is never executed.

## Reproduce

Run from the repository root; Python 3 standard library plus `tools/x86_115.py` (and the modules it loads).

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-builder-receipt-row && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-builder-receipt-row/emulate.py   # static checks, 54 blocks, mutations
(cd src/evm && cargo +1.95.0 test --offline --locked --test builder_receipt_row_115)
```

`emulate.py --write` regenerates `cases.tsv` (about 8 s). Without `--write` it fails when a static check fails, a
block halts, the three builders disagree on any case, a row's logs differ from its result's logs, a mutation
control is not detected, or a fresh interpretation differs from the committed table. `offline.log` holds the
commands and their output.

## Evidence

Static (each line is re-checked by `static_checks` in `emulate.py`):

- revm is called through GOT `0x64e6e38` (`R_X86_64_RELATIVE` to `0x433e7a0`) at `0x29a7bb2`. `cmp dword
  [rsp+0x2e0], 1; jne` at `0x29a7bb8` splits the result: on `1` (`Err`) the builder calls `0x29e12d0` on the
  error and `0x29e3f40` on the transaction and jumps back to the transaction loop head `0x29a6f08`
  (`0x29a7c10`), so an `Err` transaction gets no receipt row, no cumulative gas and no per-address gas. On `Ok`
  the 0x78-byte result is copied to `[rsp+0x200]` (`0x29a7cae..0x29a7d0f`).
- The result word at `+0x00` selects the gas words: with `rbp = 0x8000000000000000` (`0x29a6e7e`),
  `lea rdx,[rcx+rbp]; inc rdx; sar rcx,63; and rcx,rdx` gives 0 for a non-negative word, 1 for
  `0x8000000000000000`, 2 for `0x8000000000000001`; the gas block is `+0x50`, `+0x40`, `+0x38` respectively
  (`0x29a8144..0x29a815f`). This is the niche layout of revm 41 `ExecutionResult` (Success holds its logs Vec
  at `+0x00`, Revert and Halt at `+0x08`), with `ResultGas` = spent `+0x00`, state gas `+0x08`, refunded
  `+0x10`, floor `+0x18` (names inferred from revm 41).
- Gas used = `max(spent - refunded, floor)` with the difference clamped at zero (`sub`, `cmovae` at
  `0x29a8178`, `cmovbe` at `0x29a817f`); the state gas word is never read. The cumulative slot `[rsp+0x50]`
  (zeroed at `0x29a6ee2`) adds it with saturation at `u64::MAX` (`cmovb rcx, -1` at `0x29a8195`). The same
  bytes appear at `0x5603506` and `0x560750c` with `rbx` and `[rsp+0x8]`.
- The same gas is added, also saturating, to the value `0x2db27d0` + `0x24221d0` return for the 20-byte address
  at `[rsp+0xd0]` (store at `0x29a8201`). That address comes from the transaction iterator's item
  (`0x29a6f4d..0x29a6f5e`); calling it the sender is an inference. The map starts as `{0, 8, 0, 0}`
  (`0x29a6d84..0x29a6dc6`).
- The row: `0x22ce230` collects the result's logs (any variant), `0x23217f0` clones them; the 0x28-byte row is
  logs `+0x00`, cumulative gas `+0x18`, success `+0x20` (`setns bl` of the result word at `0x29a83e4`, stored
  at `0x29a8443`), transaction type `+0x21` (the transaction enum's tag byte `[rsp+0x9e0]`, `0x29a8204`), pushed
  at `0x29a846c..0x29a84a1` after a grow through GOT `0x64e6e40` when `len == cap`.

Interpreted (`cases.tsv`, 18 blocks per builder, 109 transactions per builder): refund, floor above / equal to
the net, refund above spent (with and without floor), nonzero state gas, a creation output, Revert and Halt
with gas and logs, a Halt reason owning heap bytes, all five type tags 0..4, a mixed five-transaction block,
cumulative saturation, a non-zero starting cumulative, per-address saturation, 70 distinct addresses plus
repeats, the row Vec grown from capacity 0, and a logs Vec with spare capacity.

Results (observed in the interpreted blocks):

- Every `Ok` result adds a row, whatever its variant. Revert and Halt rows have success 0 and keep the logs
  their result carries (`revert-gas-and-logs`, `halt-gas-and-logs`; each row's logs read back equal to the
  result's logs in all 327 rows).
- Gas used is `max(spent.saturating_sub(refunded), floor)` for all three variants, from each variant's own
  gas block; the cumulative gas in each row is the running saturating sum, starting from the slot's value.
- The per-address total is the saturating sum of the gas used by that address's transactions in the block
  (`block-mixed`: `a1` 46000 then 110000). With more than 63 entries `0x2db27d0` changes the map's form
  (`cmp [r15+0x18], 0x3f; jbe` at `0x2db295f`; two frees in `many-addresses`); the totals are unaffected.
- The output `Bytes` of Success and Revert is dropped once; a Halt reason with heap bytes is freed.
- The three builders produce identical outputs on all 18 blocks.

Mutation controls (one target byte each; each must change at least one block of `0x29a6b90`): `0x29a8181`
`0x46 -> 0x47` (max -> min), `0x29a817a` `0x43 -> 0x42` (keep the wrapped difference), `0x29a8197`
`0x42 -> 0x43` (cumulative wraps), `0x29a815d` `0x75 -> 0x74` (Revert/Halt gas offsets swapped), `0x29a83e5`
`0x99 -> 0x98` (row success inverted). All five are detected.

## Implementation and comparison

`src/evm/src/block_receipts.rs` (new) adds `ResultGas::used`, `ReceiptRow` and `BlockReceipts::push_result`
(rows, saturating cumulative gas, saturating per-address totals). `src/evm/tests/builder_receipt_row_115.rs`
replays all 54 rows of `cases.tsv` and compares rows (type, success, cumulative gas, log count), the
per-address value after each transaction and the final cumulative gas: 54 of 54 match. Three model mutations
are detected (`offline.log`): wrapping cumulative gas, ignoring the floor, and dropping failed transactions'
logs.

Not changed here, recorded for the owner of `src/evm/src/executor.rs` (pinned by
`RE-011-node115-part-evm-01-proof/source.sha256`): its receipt path adds gas with `self.gas_used += gas_used`
(no saturation), keeps no per-address gas total, and builds `Receipt` from its own journal logs; #115 rows take
whatever logs revm's result carries for every variant and saturate both sums. Wiring `BlockReceipts` into the
executor is left to that owner. RPC receipt fields (`gasUsed` as a difference of cumulative values,
`effectiveGasPrice`, `blobGasUsed`) are in `RE-011-evm-receipt-selection-115` and the `RE-011-i3922-*` packets.

## Results and limitations

- 54 interpreted blocks (18 per builder), 0 halts, static checks pass, 5 of 5 target mutations detected; the
  Rust model matches 54 of 54; 3 of 3 model mutations detected.
- Not established: what `0x2dc89a0` records before the slice; where the per-address totals and the row Vec go
  after the block (`[rsp+0x180]` and `[rsp+0x70]` are read at `0x29a8763` and `0x29a870e`); the map's second
  form; byte identity of any builder; how revm 41 fills Revert/Halt logs in HyperEVM's configuration. No gate
  change is requested.

Next question: the consumer of the per-address gas totals and of the row Vec after the transaction loop
(`0x29a86de` onward), and what `0x2dc89a0` records per transaction.
