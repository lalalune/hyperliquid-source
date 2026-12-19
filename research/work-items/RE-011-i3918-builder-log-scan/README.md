# RE-011: the per-transaction log scan of the node #115 HyperEVM block builders, interpreted

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-evm-deposit-log-filter` and
  `RE-011-i3918-corewriter-parser-emulation`, which both left open what the 32 context bytes are and how the
  builders walk the logs).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission; no reference source is copied.
- Claim status: observation (cited instruction bytes, re-checked by `emulate.py`; interpreted outputs of the
  target's instructions) plus inference (the names "transaction hash", "revert" and "halt"; see below).
- Scope included: the scan slices of the three builders that reach the deposit filter and the CoreWriter
  parser through the GOT: `0x29a84a9..0x29a85f8` in `0x29a6b90` (FDE `0x29a6b90..0x29a9e57`),
  `0x560384c..0x5603980` in `0x5601e50` (FDE `..0x5605ed6`) and `0x5607857..0x5607992` in `0x5605ee0`
  (FDE `..0x5609de8`), run as real code with everything they reach: the deposit filter `0x42100c0` (GOT
  `0x64e6e48`) with its decoders, scaler and map search; the parser `0x38bf120` (GOT `0x64e6e58`) with its ABI
  decoder, disabled-set search, action decoders and `Vec::push` `0x3913e20`; the 0x48-byte `Vec` grow
  `0x5962af0` (GOT `0x64e6e50`).
- Scope excluded (stubbed): jemalloc allocate/reallocate/free, libc `memcpy`/`memset`/`memcmp`, the `Bytes`
  vtable drops, `std_detect`, the lazy static read `0x1560a40` and the built-action drop `0x38f74f0` on the
  refusal path, and the parser's three user checks (`*0x64e7a30`, `0x46dc450`, `0x3cb1c20`, interpreted as real
  code in `RE-011-i3918-corewriter-user-gate`), which answer "pass" except for the user a case refuses. The
  rest of each builder (transaction conversion, revm execution `0x433e7a0`, receipt and bloom building) is not
  run: the harness writes the frame slots the slice reads. No byte window is added and no gate changes. The
  binary is never executed.

## Reproduce

Run from the repository root; Python 3 standard library plus `tools/x86_115.py` (and the modules it loads).

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-builder-log-scan && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-builder-log-scan/emulate.py     # static checks, 48 blocks, mutations
(cd src/evm && cargo +1.95.0 test --offline --locked --test builder_log_scan_115)
```

`emulate.py --write` regenerates `cases.tsv` (about 5 s). Without `--write` it fails when a static check fails,
a block halts, the three builders disagree on any case, a mutation control is not detected, or a fresh
interpretation differs from the committed table. `offline.log` holds the commands and their output.

## Evidence

Static (each line is re-checked by `static_checks` in `emulate.py`):

- The 32 context bytes are the transaction hash. `0x29a6b90` calls `0x22da790` at `0x29a7ac0`
  (`e8 cb 2c 93 ff`, `rdi` = the 0x150-byte transaction just copied to `r13`), loads 32 bytes from the
  returned pointer and stores them to `rsp+0x380/0x390` (`0x29a7acc`, `0x29a7ad4`), the slot the scan passes as
  `r8`. `RE-011-evm-envelope-hash-22da790` identifies `0x22da790` as the envelope's cached hash accessor (five
  tx-type arms, `OnceLock` cells). The other two builders call `0x5adfc70` (`0x5602e7d`, `0x5606ed5`) and store
  to `rsp+0x1c0/0x1d0`. `0x5adfc70..0x5adfd5b` has the same 235 bytes as `0x22da790` except 19 bytes, all inside
  its PC-relative operands (the jump-table `lea` and five `call rel32`); that it is the same accessor for the
  other builders' transaction type is an inference.
- The scan gate is the sign of the execution result's first word: `cmp qword [rsp+0x40], 0; js` at
  `0x29a84a9` (`[rsp+0x1e8]` at `0x560384c`, `[rsp+0x1e0]` at `0x5607857`). In `0x29a6b90` the word is copied
  from the result at `0x29a813b`; the receipt's success byte is `setns` of the same word (`0x29a83e4`,
  `0x29a83f4`; `0x5603780`/`0x560378e`, `0x560778e`/`0x5607799`). A 0x28-byte receipt row carrying that byte is
  pushed at `0x29a846c..0x29a84a1` on the straight-line path before the gate, so a failed transaction keeps its
  receipt (its other fields, inferred: logs, cumulative gas, tx type). `0x29a8296..0x29a82b1` branches three
  ways on the word; the vectors use `0x8000000000000000` and `0x8000000000000001` for the two failure classes,
  and calling them revert and halt follows revm's `ExecutionResult` order (inference).
- Per log (0x50-byte alloy `Log`, stride `add r15, 0x50` at `0x29a8528`) the slice calls the filter first
  (`0x29a857b`, `0x5603919`, `0x560792b`), pushes the 0x48-byte record when `out+0 == 1` (`0x29a8581`,
  `0x29a84db..0x29a8520`), and only otherwise calls the parser on the same log (`0x29a85d7`, `0x5603975`,
  `0x5607987`) with `rdx` = the output struct whose `+0x00` Vec holds the deposits and `+0x18` Vec the 0x128-byte
  CoreWriter elements. The GOT slots resolve through `R_X86_64_RELATIVE` to `0x42100c0`, `0x5962af0`, `0x38bf120`.

Interpreted (`cases.tsv`, 16 blocks per builder, 22 transactions, 69 logs): mixed logs (CoreWriter actions 2,
7 and 3, a native `Received`, two ERC-20 `Transfer`s with exponents 0 and 2, an unrelated log) under success,
revert and halt; no logs; multi-transaction blocks with a failed transaction in the middle; refused frames
(version 2, action 14), a disabled action and each of the three user refusals in the middle of a log list;
a `RawAction` log emitted by `0x2222..22` and a `Received` log emitted by `0x3333..33`; both Vecs grown from
capacity 0; two transactions with the same hash. Per builder: 14 deposits, 26 CoreWriter elements, 52 filter
calls, 38 parser calls; the `calls` column records, for each call, the log index and whether `r8` pointed at
32 bytes equal to the transaction hash (always 1). Each element's user (`+0xf0`) and context (`+0x104`) are
read back from the pushed bytes.

Results (observed in the interpreted blocks):

- Only a successful transaction is scanned. A reverted or halted one reaches neither the filter nor the parser
  (`mixed-revert`, `mixed-halt`, `block-three-tx`, `block-halt-between`).
- Every log of a successful transaction goes to the filter, in order; the parser sees exactly the logs the
  filter did not turn into a deposit. A refused CoreWriter log (bad frame, disabled action, refused user)
  pushes nothing and the scan continues with the next log.
- Both Vecs accumulate across the block in log order; every deposit record and every CoreWriter element
  carries the 32 hash bytes of the transaction whose log produced it (two transactions with the same hash,
  `same-hash-two-tx`, give the same context; nothing per-transaction such as an index is added).
- The three builders produce identical outputs and call traces on all 16 blocks.

Mutation controls (one target byte each; each must change at least one block of `0x29a6b90`): `0x29a84b0`
`0x88 -> 0x89` (`js` -> `jns`), `0x29a8589` `0x75 -> 0x74` (`jne` -> `je` after the filter), `0x29a852b`
`0x50 -> 0x00` (log stride). All three are detected.

## Implementation and comparison

`src/evm/src/block_log_scan.rs` (new) adds `ExecutionStatus` and `ScannedLogs::scan_transaction`, which takes
the deposit filter and the CoreWriter step as closures. `src/evm/tests/builder_log_scan_115.rs` replays all
48 rows with `deposit_filter::deposit_record` and a CoreWriter step built from the crate's existing rules
(`parse_core_writer_frame`, `split_core_writer_payload`, `decode_core_writer_action9`,
`core_writer_action_values_admitted`, `core_writer_user_gate`, `core_writer_action_variant`) and compares the
deposits, the CoreWriter elements (tag, user, context) and the call trace. 48 of 48 match. Two model
mutations are detected (`offline.log`): scanning failed transactions, and calling the CoreWriter step after a
deposit.

Not changed here, recorded for the owner of `src/evm/src/executor.rs` (pinned by
`RE-011-node115-part-evm-01-proof/source.sha256`): `extract_l1_effects` and its caller gate on
`receipt.success()`, which agrees with `0x29a84a9`. It differs from #115 in four ways the vectors show:
it has no ERC-20 `Transfer` deposits (`0x42100c0` token-map path); it emits `CoreWriterRejected` /
`CoreWriterMalformed` effects where #115 pushes nothing; it tags effects with the transaction index where #115
stores the transaction hash; and it returns one mixed stream, where #115 keeps two Vecs and `0x2c71250` runs
all deposits before any CoreWriter action (`exchange::end_block`). Wiring `ScannedLogs` into the executor is
left to that owner.

## Results and limitations

- 48 interpreted blocks (16 per builder), 0 halts, static checks pass, 3 of 3 target mutations detected;
  the Rust model matches 48 of 48; 2 of 2 model mutations detected.
- The CoreWriter logs in the vectors carry canonical ABI `bytes`; the test's CoreWriter step decodes only that
  form. The ABI decoder `0x392c7a0`'s handling of non-canonical encodings is not characterised here.
- Not established: the revm result type and the names of its variants (only the sign test is used); how the
  other two builders' transaction type differs from `0x29a6b90`'s; byte identity of any builder. No gate
  change is requested.

Next question: the per-transaction path of `0x29a6b90` between the hash and the scan, i.e. how the execution
result of `0x433e7a0` (GOT `0x64e6e38`, called at `0x29a7bb2`) becomes the receipt row pushed at
`0x29a846c..0x29a84a1`.
