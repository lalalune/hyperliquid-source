RE-002-node115-part-vendored-crates-14-twap-states
==================================================

One node #115 function on the vendored-crates part 14 list (issue #11389): 0x2ebe9d0 (567 bytes), the
serde_json `SerializeMap::serialize_entry` that writes the `twapStates` entry of the info-api `WebData2`
response. Its only caller is the field wrapper 0x2f15e00 (key `twapStates` at 0x6441a6, length 10, tail jump
at 0x2f15e14), which the WebData2 writer 0x2f13180 calls with `rbx+0x1c8` (0x2f1338f, 0x2f13399). Both are
registered already and are not credited here. The window is upstream serde code (dependency
vendored-crates), instantiated over an info-api type, so it is attributed to info-api.

Type model (from the layout recorded in RE-004-node115-twap-state-number-text, not re-derived here):
`twapStates` is an `L1Map<u64, TwapState>` whose ring items are 128 bytes (`shl rdx,7` at 0x2ebeae1..0x2ebeaef),
i.e. a u64 key and a 120-byte state. The packet models the state as `TwapStateView` with the twelve camelCase
fields of the writer 0x2ed8740 (coin, user, side, sz, executedSz, executedNtl, minutes, reduceOnly, randomize,
timestamp, trigger, stopPx) and plain f64/u64/String/H160 field types, which give the same 120-byte size.
The field types other than the size do not enter this window (the state writer is a separate call).

Build: the trading-state encoder library of RE-002-node115-trading-state-encoders with the first six edits of
RE-002-node115-part-vendored-crates-14-reserve-rmp, plus the model appended to `l/src/exch.rs` and passed to
the serializers with `all::<TwapStatesView>()` (plan.json `edit`); 16 codegen units.

Observations (offline.log)
- Control, `--plain` (control edits only, no TWAP model): the target does not match.
- `--rebuild DIR --write` and `--rebuild DIR`: 1 of 1 matches, and the rebuilt body equals the stored one.
- `python3 packet.py`: 1 function, 567 bytes, 537 raw-equal. Every byte outside the relocation fields is
  equal; 4 of 4 negative controls are rejected. Callee sizes: 5 equal, 1 different: the called
  `collect_seq` (target 0x2eb29b0, 2,749 bytes) compiles to 2,920 bytes here.

Not matched: 0x2eb29b0 (the `[[key,state],...]` loop). The target calls the u64 key writer 0x2eac1f0 out of
line (twice) and the state writer 0x2ed8740 from one call site, and it does not unroll the B-tree descent.
This build inlines the itoa key writer, calls the state writer from two sites and unrolls the descent by 8.
With `-C llvm-args=-import-instr-limit=70` it compiles to 1,449 bytes (further off). Those two scratch
comparisons are not part of offline.log; treat them as notes, not evidence.

Limits
- Relocation fields are recorded from #115, not linked.

Rebuild after upstream harness change (2026-12-23)
- 891efa0788 changed the shared encoder harness (SeqMap through indexmap serde_seq; two LevelSummary roots removed), so
  the plan edit for SeqMap no longer applied. plan.json now carries two edits that restore the earlier harness text.
  The rebuild with them gives the stored bodies again (last entry of offline.log).
