# RE-002 #11390 · Rust core search constructor and failure paths

Foundation dependency, Linux x86-64 node #115 ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22ab735b520da926c0c975091183863ec088e6a2.

## Evidence

Change types: non-ui

Test results: Two identical static runs on Linux with Python 3.12.3,
pyelftools 0.33, GNU ar 2.42 and published Rust 1.95.0 x86-64 Linux
libcore (MIT OR Apache-2.0). From repository root

    p=research/work-items/RE-002-node115-i11390-a/searcher-failures
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log pins the compiler, archive and object. TEXT
and FDE give raw equal count, length, target SHA-256, object and target
hex. FRAME gives object offset, target FDE and CIE addresses and CIE hex.

Proof of change: backtrace-pattern bound the call at 0x5cac0e3 to
0x64dfcb8. sysroot-call-link already compared the constructor. This
replay connects its two slice-index and three bounds failures to
complete helper bodies, diagnostic records and ordinary unwind programs.

| Function | ELF interval | Raw | Placed | FDE raw / placed |
|---|---|---:|---:|---:|
| StrSearcher::new | 0x167ff90..0x16804f4 | 1336 | 1380 | 42 / 48 |
| panic_bounds_check | 0x1680cbf..0x1680cfc | 49 | 61 | 22 / 28 |
| slice_index_fail | 0x16817e0..0x16818a8 | 164 | 200 | 22 / 28 |

## Implementation and comparison

All five 24-byte Location sections uniquely match by bytes and RELATIVE
path content. Line 1396 distinguishes columns 18 and 40. The three
bounds sites carry lines 1639, 1685 and 1686. The four format strings
are unique in .rodata. Resolve GOT references from dynamic relocations
with the logged destination hypotheses. Both integer Display slots
reach 0x1689420. Only 0x64e0a98 fits +32 in both helpers, rejecting
the backtrace callback's 0x64df6c8. This choice is target-selected.
Place 23 signed S-4-P fields with no masks. Verify object PC32 range
and CIE against actual target FDEs, recomputing CIE distance and PC.
All 1,641 code and 104 frame bytes match after placement. Changing
each byte individually breaks equality.

## Results and limitations

Controller review candidates are FDEs 0xcc2f18+48, 0xcc3078+28 and
0xcc31bc+28 (decimal sizes), subject to overlap checks. Retain existing
text and data coverage once. No new build, runtime or gate claim.
Display and panic_fmt endpoints are static bindings only. Next follow
the string boundary error arm from the same Pattern caller.
