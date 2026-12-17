# RE-008 #3926 consensus proposal candidate ordering

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base dff6323f1a6b6e4fe5f8d2d6851893152d8993dc. Independent MIT Rust using
the pinned Rust core implementation through the standard slice API.

## Reproduce

From repository root, using installed rustc 1.95.0 and tools in trace.log

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc
python3 "$p/proposal-sort-26d3cc0/compare.py" | diff - "$p/proposal-sort-26d3cc0/trace.log"
bash "$p/proposal-prefix-watermark/replay.sh" | diff - "$p/proposal-prefix-watermark/trace.log"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: the previous continuation required ordered input. timeout_ingress now passes unordered time-eligible candidates through both exclusions, sort, prefix and watermark after TC admission. A smaller later candidate would win under input order.
Test results: 67 passed including ties at 2, 20, 21, 65 and 101 rows. Previous 768 cases replay unchanged. make verify passed. Shared catalogue check reported stale README.md.
Runtime logs: after.log (test stdout without blank lines), trace.log (static ELF VA bytes, FDEs, call controls and raw comparison), unpinned.log (negative). No captured execution.

## Implementation and comparison

0x2e1466d stores a 64-byte row with size, auxiliary word, hash and
three order fields. 0x2e14acc bypasses sorting for fewer than two survivors.
2 through 20 enter 0x26d3cc0 with prefix length 1 from 0x2e152cb.
Both comparison sites use signed +48 then unsigned +52 and +56. Equal
keys do not shift. The Rust layout leaves four bytes of tail padding.
The 21+ arm uses slot 0x64e87a0 bound to 0x4f3b1f0, already registered
as foundation rust-core driftsort_main. Stable ordering for this arm is
an inference from dispatch and library identity. Its deeper helpers and
the proposal time filter remain outside this comparison.

## Controller registration candidate

Register rust-core dependency insertion_sort_shift_left at ELF VA
[0x26d3cc0,0x26d3e04), offset 0 in compiler.hex. body.json binds source,
compiler label, target file offset and result. Two standalone rlib builds
of the integrated module with rustc +1.95.0 --edition=2024 -O --crate-type rlib
produce identical relocation-free sections. All 324 bytes match without
masks, including the final ud2. The script extracts compiler bytes before
reading the ELF. All 324 individual byte flips and 8 caller mutations fail.
A tuple key yields 378 bytes. Building proposal_order.rs in /tmp outside
the repository override with rustc 1.97.1 and the same flags yielded 322
bytes (unpinned.log retains nm and objdump -dC with branch names trimmed).
No whole-crate layout, caller byte match or gate claim. Next resolve the
time threshold and candidate key construction at 0x2e14826..0x2e1499b.
