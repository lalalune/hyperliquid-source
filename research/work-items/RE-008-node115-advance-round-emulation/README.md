# RE-008: #115 round advancement at `0x2e19920`, emulated over exact vectors

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `d643d35300efa1256797d0cf3c903a51f79792f2`.
- Claim status: observations from interpreting the target bytes with stubbed callees;
  helper names (duration, time-of-day, date) and the date encoding are inferences.
- Scope: `0x2e19920..0x2e1a118` (2,040 B), the state transition that consumes a QC or TC.
  It runs after `0x2e08750`, whose call arguments `RE-008-node115-qc-consume-emulation`
  fixed. The three helpers at `0x15ed960`, `0x162a9a0` and `0x16290d0` are executed, not
  stubbed. Compared with `node115-consensus` `round_progression::advance_round`, which was
  added on 2026-11-26 and not previously checked by execution. Excluded: proposer
  selection, event delivery, timers, counters and release helpers. Recording stubs stand in
  for these.

## Reproduce

Python 3.12.3, Capstone 5.0.7 (decoder in `tools/x86_115.py`), cargo/rustc 1.95.0.

```sh
p=research/work-items/RE-008-node115-advance-round-emulation
python3 $p/verify.py            # re-derives facts.tsv, advance.tsv, controls.tsv; fails on drift
python3 $p/rust_controls.py     # Rust corruption controls (restores round_progression.rs)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test advance_round_vectors
python3 -m unittest tests/test_node115_advance_round_emulation.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the three TSV files. The binary is only read.

When this packet was written the shared decoder stopped at `lock cmpxchg r/m8, r8`
(`f0 [41] 0f b0`, the lock fast paths) and at `shld r/m64, r64, cl` (`48 0f a5` in
`0x15ed960`), and `verify.py` re-decoded exactly these two forms as the `0f b1` and `0f ad`
forms the shared decoder models, then narrowed the width or flipped the shift direction.
Since `e8c0cda104` (RE-011 #3922) `tools/x86_115.py` decodes `0f b0` and `0f a5` itself.
`verify.py` now uses the shared decoding, requires every `0f b0` / `0f a5` instruction it
returns to be one of the two audited forms and to equal the former local decoding, and
refuses any other form of those opcodes. `facts.tsv` still lists all six such sites with
their operands (`local_decode` rows), and the vectors are byte-identical to the local
decoding, as the earlier trial run with the two forms added to the shared decoder showed.

## Evidence

The pre-state has pending timeouts at `+0x818` (`4, 0xdead000, 2, 7`), a stored TC of
`0x5a` bytes at `+0x838`, counter 6 at `+0x8c8`, flags `0x0101` at `+0x8d0` and both timer
bytes clear (A26..A30 set both). The 44 vectors in `advance.tsv` vary the current round
(`+0xae0`), the last voted round (`+0xae8`), the certificate round, TC presence, the
proposer answers, the pacing byte (`+0xbd4`), the clock date (`+0xb9c`) and time of day
(`+0xba0`), the seed at `+0x78`, the shared cell and the timer bytes. Every changed byte of a 0x1000-byte state window falls in a named
field, or the run fails.

1. AL is `cert >= state+0xae0` unsigned (`setae` at `0x2e19fe0`). A stale certificate
   (A01..A03) changes no state byte. A present TC is released through `0x2df8f70`, and
   nothing else is called.
2. Otherwise `+0xae0` becomes `cert + 1`, saturating at `u64::MAX` (A14, A15). The
   timeout collection is released by `0x2dfbd90` and rewritten as `0, 8, 0, 0`. The 0x90-byte
   TC record is copied to `+0x838` whether it is present or not. `+0x8c8` and the word at
   `+0x8d0` become zero.
3. With a TC, proposers for the current round and its saturating successor are queried
   first. The event kind is `cert == cur ? (+0xae8 == cur) : 2` (`sete dl; cmp rbx, r14;
   mov ecx, 2; cmove ecx, edx` at `0x2e199e1..0x2e199ef`): 2 for a later round whatever
   `+0xae8` holds (A08, A15, and A24/A25 with `+0xae8` equal to the current round), else
   1 when `+0xae8` equals the current round and 0 otherwise.
4. The event sink, slot `0x64e7508` -> `0x4eca000`, receives `state+0x3d8` and a record with
   the TC byte, the kind, a word at `+8` (`0x8000000000000001` without TC, the last voted
   round with one), the old round at `+0xa0` and the new round at `+0xa8`.
5. Under the lock byte at `[state+0xad8]+0x10`, slot `0x64e5b78` -> `0x57e7100` receives
   code 6 (same round, no TC), 7 (same round, TC) or 8 (later round), with increment 1.
6. Unless the dword at `state+0x78` is 2, the cell at `[state+0xa8]+0x18` is updated
   under its lock. It is first filled from the 48 bytes at `state+0x78` if its tag is 2.
   It then becomes `(1, cert)` unless it already holds tag 1 with a larger round (A17..A22).
   A tag-0 seed fills an unset cell and is then replaced (A41). An unset seed skips the
   update even when the cell holds a smaller round (A42). A stale certificate skips it
   (A43), and the TC path performs it (A44).
7. Without a TC and with `+0xae8 != cert`, the 12-byte time at `+0xb90` becomes the time at
   `+0xb9c` plus `0.05` s (`0x459038`), or plus zero when the byte at `+0xbd4` is clear
   (A13). From `2026-12-16 00:01:40` the result is `00:01:40.05` (A04). From
   `23:59:59.99` it rolls to `2026-12-17 00:00:00.04` (A16). The date dword uses
   `year << 13 | ordinal << 4 | flags`, an inference that matches the overflow fallback at
   `0x4679d0`, which decodes as `+262142-12-31 23:59:59.999999999`. Inside a leap second
   (nanoseconds of at least 1e9) the delay stays in it (`1.5e9` becomes `1.55e9` at second
   59, A31) unless it reaches the next second (`1.96e9` gives second 60 and 0.01 s, A32;
   `1.95e9` gives exactly second 60, A33). Without pacing a leap time is copied unchanged
   (A39). `100.95` s carries to second 101 (A34). Year ends roll `2026-12-31` to
   `2027-01-01` with flags `0o13` (A35), `2028-12-30` to ordinal 366 (A36) and `2028-12-31`
   to `2029-01-01` with flags `0o16` (A37). Rolling past `+262142-12-31` stores the fallback
   (A38). A last voted round above the certificate also triggers the write (A40). The next
   year's flags follow the Gregorian rules: `2027-12-31` gives `2028-01-01` with flags
   `0o04` (A45), `2031-12-31` gives `0o02` (A47) and `2399-12-31` gives `0o04` (A49, leap by
   the 400-year rule), while `2099-12-31` gives the common year `2100` with `0o13` (A48). The
   low three bits wrap to 7, not 0: `2029-12-31` gives `2030-01-01` with `0o17` (A46).
   `+262141-12-31` gives `+262142-01-01` with `0o16` (`0x7fffc01e`) and no fallback (A50).
8. The primary timer `[state+0xa98]` is reset to now (`0x5c842e0` with clock 1) plus
   `+0xa88/+0xa90`, and `+0xaa0` becomes 1. The proposer of the new round is then queried.
   Tag `0x2e` with the address at `+0xbc0` resets `[state+0xab8]` by `+0xaa8/+0xab0` and
   sets `+0xac0` (A11, A15, A23). An error result is released and changes nothing else
   (A12). The stores at `0x2e19e63` and `0x2e19f45` (`mov byte [r15+0xaa0/0xac0], 1`) are
   the only writes to these bytes in the body: a byte that is already set stays set when
   another node leads the new round (A26) or the lookup fails (A27), and A28 re-arms it.

`controls.tsv`: twelve single-instruction mutations (stale bound, saturation `cmov`,
skipped kind, counter constant, cell tag and bound, pacing guard and flag, flag clear,
proposer tag, return predicate) each change 1 to 45 vector outcomes.

## Implementation and comparison

`round_progression.rs` now models items 6 and 7. `RoundState` carries the clock
(`+0xb9c`), the earliest vote time (`+0xb90`), the pacing byte (`+0xbd4`), the seed
(`+0x78`) and the shared mark, as `PackedDateTime` triples and `CertifiedMark` values
(`Unset` for tag 2, `Other` for tag 0, `Round(r)` for tag 1). `packed_add_subsecond`
reconstructs the time arithmetic and `record_certified_mark` the locked update.

`src/node115-consensus/tests/advance_round_vectors.rs` replays all 50 vectors through
`advance_round`. It checks the returned flag, an unchanged state and unchanged native bytes
for stale certificates, the new round, the reset collection, the stored TC, the counter and
flags, both timer flags against the emulated bytes (an unchanged byte keeps its `timers_in`
pre-state), both timer resets, the earliest vote time and the first 16 bytes of the shared
cell by value, `metric_code` against the native counter code, `transition_kind` against
the event kind, and the exact sequence of proposer queries. Result: 1 passed.
`rust_controls.py` applies eighteen corruptions to `round_progression.rs`, and each fails
the test (`rust-controls.log`): treating an equal round as stale, swapping metric codes,
querying the old round's leader, keeping the timeout counter, testing the last voted round
before the skipped round (M5, failed by A24), clearing the leader flag when another node
leads (M6), toggling the primary flag (M7), comparing the last voted round with the old
round for the delay (M8), ignoring the pacing byte (M9), treating a leap second like any
other second (M10), keeping the date on a year's last ordinal (M11), skipping the seed copy
(M12), updating the mark without a seed (M13), dropping the 1..7 wrap of the flag bits
(M14, failed by A46), the Julian leap rule (M15, A48), falling back on reaching year 262142
(M16, A50), treating every year as common (M17, A45) and forcing flag bits 4 in leap years
(M18, A47).

## Review corrections

- Round-1 review finding 1: no retained TC vector had a later certificate round with
  `+0xae8` equal to the current round, so a model that tested the voted round first (M5)
  still passed. A24 (`cur=10, voted=10, cert=12`, TC) and A25 (the same, leader of round
  13) fix that case. The emulated kind is 2 (`event:1:2`), the model already returned
  `SkippedRound`, and M5 now fails. The original 23 vectors are unchanged.
- Round-1 review finding 2: every vector started with `+0xaa0` and `+0xac0` clear, so a
  model that cleared the leader flag when this node does not lead (M6) still passed.
  A26..A30 start with both bytes set: the target keeps them set on every path (the only
  stores write 1), the model keeps them too, and M6 and M7 now fail. The new `timers_in`
  column feeds the Rust pre-state.
- Round-2 review findings 1 and 2: A31..A44 retained only two year rollovers, both into
  common years (A35, A37), and the fallback (A38). Model mutations of the leap rule, the
  century rule, the 1..7 wrap of the flag bits and the year bound still passed. A45..A50
  add the year ends 2027, 2029, 2031, 2099, 2399 and 262141. Their emulated results equal
  the reviewers' (`0xfdc01f`, `0x106801b` and `0x7fffc01e` for 2029, 2099 and 262141) and
  a proleptic Gregorian computation of the chrono flags. The model already matched every
  row, and M14..M18, the reviewers' mutants, now fail. A01..A44 are unchanged.

## Results and limitations

- 50/50 vectors agree with the model on every field it represents. All 12 target
  mutations and 18 model mutations are detected. The year arithmetic is pinned for valid
  dates in years 2026..262142; years before 1 and packed dates whose flags contradict their
  year are not exercised. The model derives the next year's flags from the finished year's
  flags and length; whether the target agrees for inconsistent inputs is not established.
- The model omits the round event record (item 4) apart from its kind, and the 32 bytes
  after the round in the seed and the cell, which `0x2e19920` copies but never reads. The
  initial values of the clock and the earliest vote time are not established; `new` uses
  zeros. Follow-up: `RE-008-node115-certified-fifo-emulation` finds both set to 1970-01-01
  00:00:00 (`0xf6401a`) by the constructor `0x2e1b6b0`, and `new` now starts there. `HotStuffVoteState::min_vote_time_nanos` in `voting.rs` still models `+0xb90` as
  nanoseconds for `try_vote`; the two representations are not yet joined.
- Stubs stand in for proposer selection (`0x595cb30`), event delivery, the counter, the
  timer reset (`0x5cf1fc0`), the clock (`0x5c842e0`), the TC and collection releases, free
  and memcpy. The lock slow paths and the overflow panic would stop the run; no vector
  reaches them. No compiled comparison or byte-window registration is claimed. No progress
  gate is requested.

Next question: emulate the FIFO upsert `0x2cacdb0` with its map helpers and bound
`certified_blocks` by the limit at `state+0x198`; then emulate `0x595cb30` against
`proposer.rs`.
