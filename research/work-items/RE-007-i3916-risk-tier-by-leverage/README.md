# RE-007 #3916 · Margin tier selection by leverage

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `432db8c937`. The [residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv)
bracketed ELF VA [0x38b4f80, 0x38b52ff) as risk. This packet compares that
single previously unregistered 895-byte FDE and tests the interpretation
in [perpetual trade limits](../RE-010-node115-exchange-perp-trade-limits/).

## Observations

In the 0x447fe90 FDE, the call at 0x447ff66 resolves a margin table via
0x64e6dc0 to 0x3c43150. The 32-bit argument loaded at 0x447ff6c goes to
0x447ff7b's call through 0x64e9500 to the selected FDE. At 0x447ff87 a
non-null result skips the [first-tier lookup](../RE-007-node115-first-tier/)
at 0x447ff91 through 0x64e94f8 to 0x38b4e20. This gives independent
attribution beyond the two surrounding window labels.

The table pointer at +16 leads to two representations. On the high-bit-only
tag the tree path visits the rightmost leaf and ascends when necessary.
At 0x38b4fcb the value stride is 32 and the byte at +24 is zero-extended.
The unsigned branch at 0x38b4fde accepts equality. The flat path walks
the two deque slices backwards in 40-byte steps. Both 0x38b52a7 and
0x38b52cb read the same byte eight bytes before the row end. The pointer
returned by 0x38b52d5 is the value at row +8. Exhaustion returns null.

## Inference and comparison

[lookup.rs](lookup.rs) reuses the [first-tier types](../../../src/clearinghouse/src/margin_tiers.rs)
and adds reverse iteration. With keys in ascending lower-bound order the
result is the stored tier with highest lower bound admitting the requested
leverage. The limit need not be monotone for this search. The caller owns
the fallback. The field names and validity of nonzero limits are inferred.

An exploratory inline iterator construction and reverse find produced 885 B.
Keeping the existing entries method separate and calling next_back in a
loop produced 895 B. Two empty Cargo homes and target directories reproduce
the symbol, body, relocation descriptions and FDE instruction stream.
Of one complete FDE, zero raw matches, one relocation-qualified match and
zero unmatched. 879/895 bytes agree raw and 879/879 outside four disp32
operands. [records.json](records.json) lists all differences. [lookup.bin](lookup.bin)
comes from the unlinked Rust object with zero operands.

| Offset | RELA, addend −4 | Target | Binding |
| ---: | --- | --- | --- |
| 868 | PC32 | 0x646ebf0 | alloc btree/navigate.rs 546:52 |
| 874 | GOTPCREL | 0x64df830 | core Option unwrap_failed at 0x1680c10 |
| 883 | PC32 | 0x646e170 | alloc btree/navigate.rs 166:35 |
| 889 | GOTPCREL | 0x64df830 | core Option unwrap_failed at 0x1680c10 |

Both file pointers resolve to 0x43a956. The verifier follows the two object
R_X86_64_64 relocations to compare the entire rustc path and each line and
column. No separate alloc or core helper credit. The FDE instruction bytes
after augmentation agree. CIE, LSDA, runtime behavior and whole-component
identity remain open. Next compare the trade-limit caller's use of the
selected tier. No progress gate changes.

## Evidence

Change types: non-ui

Test results: Static Linux x86-64 replay with rustc 1.95.0, opt-level 3,
overflow checks, one codegen unit. Seven tests passed, including three new
checks for empty tables, wrapped storage, unsigned limits and deep trees.
All 19 corruption controls were rejected. Global overlap checks passed
before and after registration at this base.

Proof of change: Run from the repository root with Python 3, pyelftools,
GNU ar and the pinned Rust toolchain.

```sh
d=research/work-items/RE-007-i3916-risk-tier-by-leverage
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
sha256sum -c "$d/MANIFEST.sha256"
python3 tools/byte_window_overlaps.py
```

Runtime logs: [Offline comparisons, controls and tests](offline.log).
The captured node was read as data only.

## Production iterator integration

At `b659f4b9ef` the production margin table already implements reverse
iteration. A second implementation in the comparison was incompatible with
the shared type. The comparison now consumes the production iterator. An
additional test checks that `tier_for_leverage` and the independent loop
return the very same borrowed row, or both miss, for each request from 0
through 256 and for `u32::MAX` in both representations, populated and empty.

Two clean release builds retained the exact 895-byte comparison body, CFI,
call bindings, and 879 equal non-relocation bytes. Only the Rust symbol hash
changed in the exported record. The original record is retained in
`records-before-integration.json` alongside the original offline log.
This does not extend the counted window.
