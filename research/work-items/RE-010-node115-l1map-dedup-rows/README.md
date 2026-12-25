# RE-010: last-wins Vec::dedup_by of L1Map::from_iter over three row types (0x231a4c0, 0x231a970, 0x231a160)

Component exchange (issue 3919, part p01). The windows are credited to `foundation`, which owns the generic
`L1Map` (see RE-001-node115-base-l1map-from-iter and RE-010-node115-l1map-row224-collect), with dependency
tag `rust-alloc` because the body is `alloc::vec::Vec::dedup_by` with the L1Map closure inlined.
Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only.

## Result

`probe.rs` is the L1Map source of the row224 packet (sort by key, then `dedup_by` that swaps the later row into
the kept slot) instantiated for three row types. Built as an rlib with rustc 1.95.0 (flags in `verify.py`:
opt-level 3, 16 codegen units, overflow checks, `-import-instr-limit=50`), it emits three `dedup_by` bodies that
equal the complete #115 FDEs below outside relocation fields. Two builds give identical bodies.

| Address | Bytes | Raw-equal | Relocations | Row | Caller |
|---|---:|---:|---:|---|---|
| 0x231a4c0 | 274 | 274 | 0 | 40 bytes, u32 key, no drop | 0x2cfd240 |
| 0x231a970 | 516 | 508 | 2 (calls 0x2311360) | (u64, V72) | 0x2cfa3f0 |
| 0x231a160 | 862 | 850 | 3 (GOT: _rjem_sdallocx, memcpy) | (u64, 128-byte value) | 0x2cfb930 |

All three windows are newly registered (1,652 bytes). `offline.log` holds the run.

## Method

The relocation fields are not linked: `verify.py` reads each call or GOT operand from #115 and checks that it
reaches a function start of the recorded size or a GOT slot, and that every imported symbol uses one GOT slot.
Seven negative controls (flipped byte, wrong digest, shifted start, dropped relocation, wrong GOT slot, wrong
callee, duplicate window) are rejected.

## Observations

- 0x231a970 calls `drop_in_place::<V72>` (0x2311360, 157 bytes, already registered as rust-core) on row+8.
  rustc reproduces this only when the V72 drop glue has other users (`use1`..`use3` in probe.rs). Without them
  the tuple drop stays out of line and the body is 440 bytes (`--drop-control`, in offline.log).
- 0x231a160 inlines the value drop (one buffer freed through `_rjem_sdallocx`) and moves rows with `memcpy`.

## Inferences and unknowns

- The row types are layout representatives: `(u32, [u32; 9])`, `V72 = { String, Option<String>, Vec<String> }`
  (field offsets 0, 0x30, 0x18) and a repr(C) 128-byte value with a String at +0x50. The node's key and value
  types are not established.
- The callers (0x2cfd240, 0x2cfa3f0, 0x2cfb930) are not compared here.

## Reproduce

    python3 research/work-items/RE-010-node115-l1map-dedup-rows/verify.py --rebuild --self-test --drop-control
