# RE-007 · Clearinghouse notional row map at 0x3cc5d00

Issue #3916, risk. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent Rust probe on 44136e308d. One full FDE compared. No gate change.

## Observations

Original ELF VAs. The caller FDE 0x4473d10..0x44770e5 references
`l1/src/clearinghouse/clearinghouse.rs` line 218 column 43 at
0x4476c60. Two producer calls at 0x4474806 and 0x4474a92 pass
their output buffers to the same builder at 0x4474816 and 0x4474aa2.
The producers are 0x3dd8250 and 0x3db8470 respectively. The second
handoff was reported in RE-007-node115-notional-consumer. This is
the risk inventory's single caller, with two call sites. The generic
foundation bracket in the residual ledger gives no independent owner.
Allocate the specialization once under risk, leaving generic ownership
open.

The entire 0x3cc5d00..0x3cc5ee1 FDE matches the private Rust
`pack` function outside six 4-byte ELF RELA fields. Of 481 bytes,
459 agree raw and all 457 outside these fields agree. Two builds
give the same body and relocations. Using the destinations below
and signed PC-relative displacements with addend -4 gives 481/481.
All other bytes, including internal branches, are compared directly.

| Operand offset | Object call | Target or slot | Role |
| ---: | --- | --- | --- |
| 76 | PLT32 | 0x4568bd0 | VecDeque shrink_to |
| 136 | PLT32 | 0x436d240 | insertion_sort_shift_left |
| 375 | PLT32 | 0x3892060 | BTreeMap from_iter |
| 418 | GOTPCREL | 0x64e9288 → 0x36f3280 | driftsort_main |
| 469 | GOTPCREL | 0x64df4a0 → 0x635de30 | allocator sdallocx |
| 477 | PLT32 | 0x63f0a50 | unwind resume PLT |

The CIE, personality, range, LSDA bytes and four call-site entries
agree under unwind_compare_115. The object CFA program has four
extra trailing zero bytes (DW_CFA_nop). The LSDA at 0x2ff0ac sends
the shrinking and large sort calls to distinct cleanups at +440 and
+427. The checker rejects a low-bit change at every byte by placement,
including the 24 masked bytes, both one-byte boundary shifts, and
each of six symbol substitutions.

## Interpretation and helper checks

The reconstruction extends RE-007-node115-notional-equal-key-consumer.
It models a 32-byte row as an unsigned u64 key and three opaque words.
The builder stably sorts by key, using insertion for lengths 2..20
and the large sort from 21. It swaps the payload on equal keys during
deduplication. The last payload per key survives. Up to 64 distinct
keys return a shrunk ring, including empty and singleton inputs.
Above 64, the retained rows go to a BTreeMap. The labels and original
Rust types are inferred.

The two-crate experiment follows the shared sort approach of
RE-010-i3919-exchange-l1map-from-rows. An upstream instantiation in
order.rs makes the large sort call indirect. In a single-crate trial
the private function was 480 bytes with a direct call. A two-crate
trial with storage selection inside pack gave 481 bytes with ten
non-relocation differences at +329..337 and +401. Passing ownership
to the inlined finish function reproduces the capacity load before
the retained-count branch. These build choices do not establish the
original crate graph.

check_map.py follows the compiled relocation symbols through both
sort paths and ring/tree operations. records.json contains the raw
hashes and differences. Of 15 distinct helper targets, 13 agree
outside their own relocation fields, including the initial sort's
drift, recursive quicksort, pivot and small sort, the ring shrink
and guard, and the tree's bulk push. The two insertion-sort instances
share the same 178 raw bytes at one target. No helper is registered
again. Helper destinations beyond the checked edges are observations.

Two helper comparisons remain unequal. At 0x3892060 the 383-byte
build and 384-byte target pair all 88 instructions. Nine calls pair,
with a direct call at +329 instead of an indirect call through
0x64e9498. The next back edge reaches +66 in both. The second
driftsort_main reached via this slot agrees outside relocations
at 0x3701c60. Its own drift function at 0x3e78df0 is 1,613 versus
1,614 bytes. Neither discrepancy is masked or credited. Full
allocator and unwind runtime equivalence, secondary panic data,
indirect callbacks within bulk push, storage meaning, all callers
and whole-component identity remain open. No vtable operand was
identified in pack. Next isolate the second sort's instantiation
across crate boundaries and compare the full tree path again.

## Offline reproduction

Run at repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Capstone 5.0.7 and pyelftools 0.33.
The locked question-rmp graph supplies tikv-jemallocator only.
Use fresh output directories. The launcher compiles two ThinLTO
builds with overflow checks, then runs only synthetic Rust tests.
These cover high-bit and repeated keys, lengths 0/1/2, 20/21,
and 63..66 retained entries with and without duplicates.
The binary is read statically.

    p=research/work-items/RE-007-risk-notional-map
    for i in a b; do
        cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j5 --target-dir work/ob-deps-$i
    done
    objdump -d -Mintel --start-address=0x3cc5d00 --stop-address=0x3cc5ee1 artifacts/node/115/hl-node
    bash "$p/run.sh" >work/notional-map.log
    sed -n '/^node #115/,$p' "$p/offline.log" >work/notional-map.expected
    sed -n '/^node #115/,$p' work/notional-map.log | diff - work/notional-map.expected
    sha256sum -c "$p/MANIFEST.sha256"

To register the first-party extent, run `python3 -B "$p/register.py"`
and `make catalogue`. The archived offline.log includes both raw
bodies, the six placements, call sites, unwind bytes and controls.
