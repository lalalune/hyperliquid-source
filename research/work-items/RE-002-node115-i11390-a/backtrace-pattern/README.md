# RE-002 #11390 · Backtrace marker search in Rust core

Foundation, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b682c87ee3bce66e3966f71bb20a6306cbac750e. ELF virtual addresses.

## Evidence

Change types: non-ui

Test results: Two static replays agree on Python 3.12.3, pyelftools
0.33, GNU ar 2.42 and rustc 1.95.0 (59807616e). Run from repo root

    p=research/work-items/RE-002-node115-i11390-a/backtrace-pattern
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log retains both compiler comparison stages,
all bindings, path records and the complete target. The series base
passed make verify with stale catalogue byte-coverage.json. Static only.

Proof of change: Both calls in the backtrace symbol callback at
0x5c8086c and 0x5c80899 reach Pattern::is_contained_in. The plain
sysroot object section 2641 is four bytes short. Wave 2 census record
738 supplies a complete 2,132-byte ThinLTO function and 23 fields.
Reuse the licensed Rust sysroot (MIT OR Apache-2.0), thinlto_sv1,
opt-level 3, overflow checks on, ThinLTO, save-temps, tikv-jemallocator
0.6.0 from RE-002-node115-thinlto-wave2-census. No new compiler run.

## Implementation and comparison

| Stage over [0x5cac060,0x5cac8b4) | Equal bytes |
|---|---:|
| Wave 2 object | 2057 |
| Replayed ten external slots, external-slots-link record 710 | 2087 |
| Six SIMD calls and seven Location references placed | 2132 |

Every field uses signed S-4-P with no masks. The six direct calls
use the same 241-byte simd_contains closure at 0x5c81370. Section
491 agrees raw over its entire FDE. The path, length, line and
column of each pattern.rs record alone yield 19 hits. Matching
consecutive data sections 2802, 2805, 2807, 2809 and 2811 leaves
only 0x64c2cc0 as their start. Sections 3906 and 3912 likewise
uniquely locate the slice error record at 0x64c4360.

The slice error LEA uses r8. Six bounds-check LEAs use rdx.
Assuming the plain object's multiplicities survive optimization,
the six uses allow 90 orders. The plain order fails. Only
2807, 2811, 2811, 2809, 2807, 2809 agrees with the target. This
last ordering is target-selected. The replay tests every permutation
and flips each byte separately in the completed comparison.

## Results and limitations

Controller candidate for placement upgrade is node115-w2-thinlto-5cac060.
Retain the earlier object and external comparison and count the range
once. Four referenced 24-byte Location records are also candidates
after overlap review. No gate requested. Recovering the original
ThinLTO symbol-bearing relocation stream would independently test
the selected order. Dynamic bcmp behavior and whole-program layout
remain outside the comparison.
