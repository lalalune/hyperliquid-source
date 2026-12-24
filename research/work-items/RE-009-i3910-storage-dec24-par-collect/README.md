# RE-009 #3910: rayon collectors of the storage snapshots 0x231e880, 0x231ef30 and 0x231eb90 (2,471 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage, dependency `vendored-crates`. The bytes are rayon 1.10.0 generic code instantiated for
  storage rows, not first-party code.
- Windows (complete `.eh_frame` FDEs): `0x231e880..0x231eb8b` and `0x231ef30..0x231f23b` (779 B each),
  `0x231eb90..0x231ef21` (913 B).
- Toolchain: rustc 1.95.0, opt-level 3, ThinLTO, overflow checks. Every crate in `harness/Cargo.lock` is a path
  dependency on sources already in this repository; there are 0 registry entries.

## Question

[RE-009-i3910-par-collect](../RE-009-i3910-par-collect/README.md) showed what the three functions do and rebuilt
777 of 779 B. It left one question open: what makes the popped `Vec` move go straight into the append operand?

## Observations

- `harness/src/lib.rs` compiles `IndexMap::par_iter().filter_map(f).collect::<Vec<_>>()` for an 80-byte and a
  48-byte row. rayon's `collect_extended` comes out at 779 B and 913 B. All bytes outside the relocation fields are
  equal: 707/707 and 841/841, with 18 relocations each.
- 0x231ef30 is compared with the same compiled body as 0x231e880. The two differ only in relocation fields; the
  bridge destination (0x29fa060 or 0x29fb190) is checked separately for each, and swapping them is rejected.
- Every destination is read from #115. The single data operand is the overflow panic Location; its path, line and
  column equal `library/core/src/iter/traits/accum.rs:204:1`.
- Without the other `LinkedList` users, or with eight codegen units, neither body matches. The 913 B body also
  matches at the default inline threshold. The 779 B body does not (829 B); it needs 325 < threshold <= 350.

## Inferences and build devices

- The answer to the question is the codegen-unit split. When `LinkedList::pop_front` is in another unit than the
  append loop, the loop copies the popped 24-byte `Vec` whole, as #115 does. The likely reason is that
  `pop_front` is still a call when the loop is first optimised and is only inlined after the ThinLTO import.
- `lists` and `collects` only fill codegen units; they are not recovered code.
- `-inline-threshold=350` is a build device, as in
  [RE-009-abci-filtered-collect](../RE-009-abci-filtered-collect/README.md) (300). It folds the item drops into the
  slice drop, which #115 has at 0x2315b70, so that the `Vec` drop is small enough to inline in the loop. The
  node's crate presumably reaches this without a flag; which source does that is not known.
- `Row`, `Item` and `Pairs` are layout stand-ins from the drop code at 0x2315b70 and 0x231eb90. Names, field
  meanings and the filter callbacks are not recovered.

## Not matched here

The bridge helpers 0x29fa060, 0x29fb190 and 0x29fc240, the row drops, and the list drops are callees only. Bodies
are unlinked: destinations are checked, not placed. Unwind tables are not compared. No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-par-collect
    python3 -B $p/verify.py --self-test --rebuild
    python3 -m unittest tests/test_storage_i3910_dec24_par_collect_115.py

`--rebuild` makes two offline cargo builds in separate target directories, each under its own empty `CARGO_HOME`,
and requires identical output; three build controls must not match. `offline.log` is one run.
