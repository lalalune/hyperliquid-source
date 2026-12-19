# RE-011: the node #115 builders' log scan and receipt gas, wired into the HyperEVM executor

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-builder-log-scan` and
  `RE-011-i3918-builder-receipt-row`, which recorded seven ways `src/evm/src/executor.rs` differed from
  #115 and left the wiring open).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission. No external source used.
- Claim status: observation (the instruction bytes `verify.py` checks in `0x2c71250`) plus the existing
  interpreted vectors of the two predecessor packets, now replayed through the executor. Names (deposit,
  CoreWriter action) come from those packets.
- Scope included: the order in which `0x2c71250` (FDE `0x2c71250..0x2c71ea5`, `l1/src/exchange/end_block.rs`
  per `RE-010-node115-exchange-orchestration-map`) consumes the two Vecs the builder `0x29a6b90` returns;
  the executor changes listed below; replaying the 48 interpreted blocks of
  `RE-011-i3918-builder-log-scan/cases.tsv` end to end through `build_evm_block_and_apply_l1_effects`.
- Scope excluded: what `0x2c71250` does with each 0x130-byte item after it is written (`0x2c70fe0`,
  `0x2bda7c0`, the `cmp [r14+0x88]` test at `0x2c71888`, the `0xe2` tag test at `0x2c71c10`); the callers of
  the other two builders `0x5601e50` / `0x5605ee0`; byte identity of any function. No byte window is added
  and no gate changes. The binary is never executed.

## Reproduce

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-executor-l1-wiring && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-executor-l1-wiring/verify.py      # static checks + 5 cargo test targets
python3 -B research/work-items/RE-011-i3918-executor-l1-wiring/mutate.py      # model mutations (restores executor.rs)
(cd src/hl-node && cargo +1.95.0 test --offline --locked --test evm_executor)
```

`verify.py` needs Python 3 with `capstone` and `pyelftools`. `offline.log` holds the commands and output.

## Evidence (static, `0x2c71250`)

Each line is checked by `verify.py` (capstone 5.0.7; the FDE is found through `.eh_frame_hdr` and the
whole extent decodes linearly):

- `0x2c71336` calls the builder `0x29a6b90` with its return slot at `[rsp+0x508]`. The deposits Vec
  (`sret+0x00`, cap/ptr/len) is moved to `[rsp+0x30..0x48]` (`0x2c71368`, `0x2c7135b`), the CoreWriter Vec
  (`sret+0x18`) to `[rsp+0x60..0x78]` (`0x2c71382`, `0x2c71375`).
- `0x2c71746..0x2c717b0` allocate one output Vec of 0x130-byte items with capacity
  `deposits.len + actions.len` (`lea r15,[rbx+r13]; imul rsi,r15,0x130`), length `[rsp+0x18] = 0`.
- The first loop walks the deposits with a 0x48-byte stride (`add r15,0x48` at `0x2c7182e`) and writes each
  item at `[rsp+0x10] + len*0x130` (`0x2c71810..0x2c71829`). It is skipped when there are no deposits
  (`je 0x2c71b52` at `0x2c717d0`) and leaves at its end (`je 0x2c71b52` at `0x2c7183e`).
- Only from `0x2c71b52` (after freeing the deposits buffer, `0x2c71b6b`) does the second loop walk the
  CoreWriter elements with a 0x128-byte stride (`imul r12,rcx,0x128` at `0x2c71b83`, `add rbx,0x128` at
  `0x2c71bf2`) and write into the same output at the running length (`0x2c71bd0..0x2c71bed`). No jump outside
  the second loop enters it except `0x2c717d0` and `0x2c7183e`.
- Three one-byte corruptions (`0x2c7183f` `0x84->0x85`, `0x2c71831` `0x48->0x40`, `0x2c71b86` `0x28->0x30`)
  each make the checks fail.

So the block's L1 items are every deposit (in log order across the block) followed by every CoreWriter
action (in log order), whatever the interleaving of the logs.

## Implementation and comparison

`src/evm/src/executor.rs` now follows #115 in the seven points the two predecessor packets recorded:

1. Deposits come from `deposit_filter::deposit_record` (`0x42100c0`): a nonzero native `Received` gives a
   record for the HYPE token with ten decimals dropped, and an ERC-20 `Transfer` from a token-map contract to
   its system address gives one too. The token map and HYPE token are read from the `L1EffectSink` (new
   default methods `hype_token`, `deposit_token`, both `None` by default).
2. Refused or malformed CoreWriter logs push nothing (`L1Effect::CoreWriterRejected` /
   `CoreWriterMalformed` and the raw-amount `HypeReceived` are gone; `L1Effect::Deposit` is new). The
   CoreWriter step is `block_log_scan::core_writer_element`: frame `0x38bf120`, payload words, action-9
   decode, value rules, the user checks through `L1EffectSink::core_writer_users` (skipped when `None`),
   and the action's L1 variant.
3. Deposits and CoreWriter actions carry the transaction hash as context (`Transaction::hash`, supplied by
   the caller; the executor does not encode or sign transactions).
4. `BlockOutput::l1_effects` and the sink receive all deposits before any CoreWriter action (`0x2c71250`).
5. The block's cumulative gas saturates at `u64::MAX`.
6. `BlockOutput::gas_by_address` holds the saturating per-sender total (`0x2db27d0` / `0x24221d0`).
7. Gas used per transaction is `block_receipts::ResultGas::used` (`max(spent - refunded, floor)`).

Not changed: the receipt keeps the executor's journal logs. Its journal drops the logs of a reverted or
halted transaction, so the scan's success gate is not observable at the executor level (see below); how
revm 41 fills Revert/Halt logs in #115 remains open.

Tests:

- `src/evm/tests/executor_log_scan_115.rs` (new) turns each of the 48 interpreted blocks into real EVM
  transactions: a per-transaction dispatcher contract calls an emitter contract installed at each log's
  address, which emits exactly that log, and then stops, reverts or halts as the vector says. The executor's
  `l1_effects` equal the vectors' deposits (context, token, amount, user) and CoreWriter elements (tag, user,
  context) in all 48 blocks (42 deposits, 78 actions in total), deposits first, and the per-sender gas
  equals the block gas. A second test checks per-sender totals across two senders.
- `src/evm/tests/builder_log_scan_115.rs` now uses the crate's `core_writer_element` instead of a
  test-local copy: 48 of 48 still match.
- `src/evm/tests/executor.rs` (system contracts end to end), `src/evm/tests/received_gate.rs` (zero gate,
  now through the deposit filter with scaling) and `src/hl-node/tests/evm_executor.rs` were updated to the
  new effect type; `RE-011-node115-part-evm-01-proof/source.sha256` and its manifest are re-pinned for the
  two files it lists that changed (`executor.rs` was already stale on `origin/main`).

Model mutations (`mutate.py`, each applied to `executor.rs` and run against `executor_log_scan_115`):
actions before deposits, no user checks, zero context, no token map: all detected. Scanning reverted and
halted transactions: not detected, because this executor's journal already discards their logs.

## Results and limitations

- Static: 40 instruction checks in `0x2c71250`, 3 of 3 corruptions detected.
- Rust: 48 of 48 interpreted blocks match end to end; 4 of 5 model mutations detected (the fifth is not
  observable here, as explained). All `src/evm` test targets pass; `hl-node`'s `evm_executor` passes.
- Only `0x2c71250`, the caller of `0x29a6b90`, is checked; the effect order for `0x5601e50` / `0x5605ee0` is
  inferred from their identical scans. ABI `bytes` decoding is canonical-only (`0x392c7a0` not
  characterised). No gate change is requested.

Next question: what `0x2c71250` does with each 0x130-byte item (the per-deposit test at `0x2c71888` against
`[r14+0x88]`, the `0xe2` CoreWriter tag at `0x2c71c10`, and the consumers `0x2c70fe0` / `0x2bda7c0`).
