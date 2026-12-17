# RE-002 #3929 · Root child constructors through RELRO descriptor pairs

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `c02c69bc6633cfebdbb6692293f5c07b6cfbb31e`.
Which complete constructor FDEs initialize one to sixteen child slots
before a visitor writes to them?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](nodes.rs) reserves N slots and
pushes N empty enum values. The [static replay](replay.py) checks two
ThinLTO builds and all 6,937 complete FDEs with one of the resulting
sixteen lengths. Of 393 exact matches it excludes ten with no matching
RELRO descriptor. The remaining 383 FDEs match 29,340 of 32,358 bytes
before placement and 32,358 after placement. No masks. This accounts
for 383 of 4,872 RELRO code destinations without an aligned body at
the base, leaving 4,489 on that snapshot.

[Records](records.json) preserve source object sections and symbols,
per-count trial totals, excluded addresses and full matches. The
descriptor tuples give header VA, drop VA or zero, receiver size,
alignment and visitor VA. The constructor VA is the parent row's
start. Offsets in [linked.bin](linked.bin) count decoded bytes.
All addresses are ELF VAs. No captured code was run.

| Child count | Exact FDEs with descriptors |
| --- | ---: |
| 1, 2, 3, 4 | 29, 155, 84, 31 |
| 5, 6, 7, 8 | 25, 18, 8, 5 |
| 9, 10, 11, 12 | 10, 5, 3, 1 |
| 13, 14, 15, 16 | 3, 1, 3, 2 |

The [worker](../RE-009-node115-locus-root-worker-order/README.md)
compares the first destination word to 0x8000000000000001 at
0x457cd76. The constructor call at 0x457cd84 uses +32, the visitor
at 0x457cd5e uses +24 and the destination stride is 24. The Rust enum
models that niche and stride. Its other variant names are hypotheses.
The compiler emits stores of the empty tag at 24-byte intervals,
leaving the remaining child bytes unspecified. A real descriptor at
0x644b370 pairs the [two-child constructor](../RE-009-node115-root-paired-captures/README.md)
at 0x46f4510 with 0x46f4560.

Of the 1,080 descriptor pairs, 642 have a relocated drop pointer
and 438 have an unrelocated zero. Size and alignment are literal
words, both method relocations and each nonzero drop resolve to exact
FDE starts. The 878 distinct visitors remain a separate question.
In particular 130 descriptors share a receiver size of 32, alignment
8 and a 951-byte visitor. They resolve to 126 distinct such visitors
and all select three children. At 0x643dfd8 this pairs 0x2d50040
with 0x2d4fbc0. No visitor bytes are credited. Next trace the two
staged pointer arrays at 0x2d50298 and 0x2d50200 into 0x26304c0.

The source uses System to expose the one-argument malloc ABI.
The [allocator boundary](../RE-001-alloc-boundary-63650-115/README.md)
and existing allocator comparison identify _rjem_malloc at 0x6355830.
The second symbol is alloc::raw_vec::handle_error at 0x141e264.
Unique GOT RELATIVE references select 0x64df480 and 0x64df498.
Both object GOTPCREL fields use S − 4 − P. Substituting the
ABI-compatible allocator entry tests placement only. It leaves the
global allocator, failure behavior, source type identities and final
link order unresolved. The ABCI allocation reflects the paired worker
contract. It does not imply every descriptor is reachable in that
worker or identify every concrete Rust trait. No gate change.

Test results: [Offline tests](offline.log) check the 24-byte layout,
alignment, empty slots, FDE and descriptor population, shifts of both
calls per FDE, wrong niche tags and malformed descriptor boundaries.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-constructors
for d in work/nodes-{a,b}; do
    mkdir -p "$d"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true -Clto=thin -Ccodegen-units=4 --emit=obj --out-dir "$d" "$p/nodes.rs"
done
rustc +1.95.0 --edition=2024 --test -Copt-level=3 -Coverflow-checks=true "$p/nodes.rs" -o work/nodes-test
work/nodes-test
python3 -B "$p/replay.py" work/nodes-{a,b}
python3 -B -m unittest -v tests/test_elf_root_constructors_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use fresh object directories. Pass --write with both builds to regenerate
the comparison and placed bytes. Replay without build arguments checks
the retained object sections.
