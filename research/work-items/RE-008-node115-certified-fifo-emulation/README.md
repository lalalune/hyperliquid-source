# RE-008: #115 certified-hash FIFO: limit 100,000 from the constructor `0x2e1b6b0`, upsert `0x2cacdb0` emulated with its map helpers

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `38ea2d5be`.
- Claim status: observations from decoding the constructor and from interpreting the
  target bytes of the upsert path; the roles named for the executed helpers (sort,
  bulk push, rebalance, split) are inferences. Allocation failure is unresolved.
- Scope: where the eviction limit read at `state+0x198` comes from, and what `0x2cacdb0`
  does to the key queue and the certified map on a miss, a replacement and eviction, in
  both map representations. It extends the record vectors of
  `RE-008-node115-qc-consume-emulation`, which stubbed the upsert, and validates the static
  policy of `RE-001-node115-mempool-fifo-replacement` by execution. Excluded: the other two
  FIFOs of the mempool, QC decoding and the rest of the constructor.

## Reproduce

Python 3.12.3, Capstone 5.0.7, NumPy, cargo/rustc 1.95.0.

```sh
p=research/work-items/RE-008-node115-certified-fifo-emulation
python3 $p/verify.py            # re-derives facts.tsv, fifo.tsv, controls.tsv; fails on drift
python3 $p/rust_controls.py     # Rust corruption controls (restores voting/certified.rs)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test certified_fifo_vectors
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the three TSV files; a full run takes about 20 s. The binary
is only read. `0x2e1fe30`, `0x2cacdb0` and the 25 helper functions listed in `facts.tsv`
(`fde` rows: size and executed instruction count) run as target code. Stubs replace only
`malloc` (`0x6355830`), `realloc` (`0x635a7a0`), `free` (`0x635de30`), the imported
`memcpy`/`memmove` and the conflict diagnostic `0x150b310`. The shared decoder handles every
executed instruction.

## Evidence

Constructor (`facts.tsv`, `ctor_*` rows, decoded from the `0x2e1b6b0..0x2e1da0e` FDE):

1. One straight-line block (`0x2e1bfca..0x2e1c129`, after `xorps xmm0, xmm0` at `0x2e1bfe2`)
   builds three 0x50-byte FIFOs at `rsp+0x538`, `rsp+0x410` and `rsp+0xb80`. Each is
   `{0, ptr, 0, 0, 0, ptr, 0, 0, 100000, byte 0}`: an empty key queue, an empty ring map
   (dangling pointer 1 for the first, 8 for the others), the limit `0x186a0` at +0x40 and a
   zero byte at +0x48. The certified FIFO's limit store is `48 c7 84 24 c0 0b 00 00 a0 86 01 00`
   at `0x2e1c11d`.
2. From `0x2e1c11d` to the copy at `0x2e1c451` there is no branch, no branch target and no
   access to `rsp+0xb80..+0xbd0`. The copy moves the five 16-byte words to `rsp+0x710..+0x760`,
   the mempool temporary at `rsp+0x670` plus 0xa0. The copy at `0x2e1c499` is the only
   instruction in the function that writes `rsp+0x750` (mempool+0xe0).
3. `0x2e1cc50` copies the 0x308-byte mempool to `rsp+0xdd8`, which is +0xb8 of the state at
   `rsp+0xd20`. `0x2e1cf68` copies the 0xbd8-byte state out after `0x2e08750` processed a QC
   in place. So the limit lands at FIFO+0x40 = mempool+0xe0 = state+0x198.
4. The callers of the constructor are `0x2af2d55` (in `0x2af0660`) and `0x2cbe3e5` (in
   `0x2cbbbe0`). Four `memcpy` calls in `.text` move exactly 0xbd8 bytes (`memcpy_0xbd8`);
   the upsert `0x2cacdb0` has a single direct caller, `0x2e20035` in `0x2e1fe30`.
5. The constructor sets the earliest vote time at `state+0xb90` (`0x2e1cb8f`, `0x2e1cb9b`) and
   the clock at `state+0xb9c` (`0x2e1ccb3`, `0x2e1ccbf`) to date `0xf6401a` with zero seconds
   and nanoseconds: 1970-01-01 00:00:00 in the packed encoding of
   `RE-008-node115-advance-round-emulation`. Both stores lie on every path to the state copy:
   `0x2e1cb57..0x2e1cf6e` is entered only at its start, and its one branch (`0x2e1cf41`) skips
   the QC call `0x2e1cf53` and rejoins at `0x2e1cf58` (`ctor_time_path`). An initial QC
   processed by that call can then move the earliest vote time through `0x2e19920`.

The leas listed in `ctor_leas` hand the base of the FIFO and mempool temporaries to callees
outside the straight-line block (and once mempool+0x118). That none of these callees writes
the limit word is an inference: their outputs are smaller objects placed at the same base.

Upsert (`fifo.tsv`, 26 vectors; `F` and `T` enter at `0x2e1fe30`, `U` at `0x2cacdb0`):

6. A miss inserts the hash into the map and appends the round to the key queue. Then,
   while the queue is longer than the limit, the oldest queued round is popped and removed
   from the map. With 3 queued rounds and a miss: limit 4 keeps all (F02), 3 evicts one
   (F03), 2 evicts two (F04), 0 evicts every row including the new one (F05) and
   `u64::MAX` evicts none (F11). Eviction follows insertion order, not round order: queue
   `9,5,7` and a miss for 6 evict 9 (F06, T01; T03 evicts 210 first from a reversed queue).
7. A present key reached through `0x2cacdb0` keeps its queue position and gets the new
   payload in place (U01, U03). The trim still runs, and can remove the replaced key
   itself (U02: limit 1 leaves only 9). `0x2e1fe30` never takes this path: a stored equal
   hash changes nothing (F12, T06) and a conflict only reaches the diagnostic (F13).
8. The queue wraps (F07) and grows by `realloc` when full (F08, 3 to 6 slots); the empty
   constructor state allocates 4 slots for both buffers (F01).
9. The map is a sorted ring of 40-byte rows or a B-tree. A miss on a ring holding 64 rows
   converts it to a tree first (F15); 63 rows stay a ring (F14). A tree with fewer than 32
   rows converts to a ring at lookup (T01). A removal that leaves 31 or fewer rows converts
   the tree back to a ring (T04, F16, U04); 32 rows stay a tree (T03). Logical rows are the
   same in either form.
10. Every vector writes only `state+0x158..+0x198`; the limit word is read, never written.

`controls.tsv`: eight single-instruction mutations (both trim comparisons, the limit
displacement, the evicted index, the three representation thresholds and the trim loop
condition) each change 1 to 13 vectors. The original bytes are checked first.

## Implementation and comparison

`voting/certified.rs` adds `CERTIFIED_LIMIT = 100_000` and `Fifo { order, limit }`, whose
`upsert` reconstructs observations 6 and 7. `HotStuffVoteState` carries it as
`certified_fifo` (default: empty queue, limit 100,000), and `record_qc_and_check_equivocation`
routes a miss through it, so `certified_blocks` is now bounded. The ring/tree representation
is not modeled; the map stays a `BTreeMap` of logical rows.

`round_progression.rs` adds `PACKED_UNIX_EPOCH = (0xf6401a, 0, 0)`, and `RoundState::new` now
starts both `clock` and `min_vote_time` there instead of at zeros (item 5).

`src/node115-consensus/tests/certified_fifo_vectors.rs` replays all 26 vectors (the `F`/`T`
rows through `record_qc_and_check_equivocation`, the `U` rows through `Fifo::upsert`) and
compares the map rows, their payloads, the key queue and the diagnostic. It also checks
`CERTIFIED_LIMIT` against the `ctor_fifo` row and `RoundState::new`'s two times against the
`ctor_clock` and `ctor_min_vote` rows. Result: 3 passed. `rust_controls.py` applies
ten corruptions and each fails (`rust-controls.log`): in `certified.rs`, not queueing a new
key, queueing a replaced key again, trimming at equality, evicting the newest key, leaving an
evicted key in the map, skipping the trim after a replacement, keeping the old payload and a
limit of 10,000; in `round_progression.rs`, starting the clock or the earliest vote time at
zero. The whole crate suite passes. No compiled-code comparison or byte-window
registration is claimed.

## Results and limitations

- 26/26 emulated vectors agree with the model; 8/8 target mutations and 10/10 model
  mutations are detected. Both constructor times match `RoundState::new`.
- The limit's only established writer is the constructor. Other writers of `state+0x198`
  outside `0x2e1b6b0` are not excluded by an exhaustive search.
- Not exercised: allocation failure and the aligned-allocation paths of `0x5963650`, trees
  of height 2 or more, and callers of `0x2cacdb0` other than `0x2e1fe30` (the E8 census
  finds none; register and slot calls are not counted).
- `HotStuffVoteState::min_vote_time_nanos` (nanoseconds, default 0 = the same epoch) and the
  packed `RoundState::min_vote_time` are still separate fields.
- No progress gate is requested. All #3926 gates remain false.

Next question: emulate the vote path `0x2e07a00`, which reads `+0xb90` and `+0xbd4`, and
join `min_vote_time_nanos` with the packed time of `round_progression`.
