# RE-010 #3919 Filtered funding keys across the long sort boundary

Exchange. Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 5f7ac195b9b9c1442e2a051b7894a566e71077e0. Offline only.

## Reproduce

From root with Rust 1.95.0 and two fresh target directories

    p=research/work-items/RE-010-node115-exchange-funding/key-collector
    for d in key-b key-c; do
        bash "$p/run.sh" "work/i3919/$d" | cmp "$p/offline.log" -
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: RE-010-i3919-exchange-begin-block-keyset-collect
checked destinations by decoding target operands. Here reuse its MIT
probe and symbol map to emit complete placed bodies from compiler
sections. Use the probe's locked release build, ThinLTO, six units and
saved objects. For each PLT32 use the named code VA. For GOTPCREL find
the unique RELATIVE slot in .got for that code VA. Encode destination
minus field VA minus four before comparing with the target. No masks.
Check the just-placed builder from key-builders against the actual callee.
These placements test the previous mapping, which used target evidence.

| Linked ELF VA range | Compiler equal | Fields | Placed equal |
|---|---:|---:|---:|
| [0x22c06b0,0x22c08e8) | 533 | 10 | 568/568 |
| [0x294c650,0x294c77d) | 297 | 1 | 301/301 |
| [0x26d2df0,0x26d2e62) control | 114 | 0 | 114/114 |

Runtime logs: offline.log retains bytes, FDEs, symbols, toolchain,
callee hashes, paths and comparison rows. At 0x2be0c2b and 0x54b79fb
follow auxiliary-set's static interpreter from elapsed sampling through
set destruction. Its reset asks for 0x22000 bytes, exceeding the current
0x20000 default. Supply that extent locally in trace.py before creating
machines. No shared tool changes. Retain the earlier successful allocation,
in-place growth and copy assumptions. The new path interprets the actual
sort wrapper and drift instructions. At drift entry require scratch at
RSP+8 with capacity 512 and R8=1. At builder entry check base, cursor,
32-entry capacity and end pointer. Existing checks cover borrowed keys
and balanced frees. No captured execution.

Test results: 20 sorted two-leaf inputs per caller, lengths 20 through
23, all separator positions with 8 to 11 keys on either side, modes
0 and 2. Row format and time inputs follow auxiliary-set. Both layouts
match release Rust Sampling::select_auxiliary on every row. Seven per
layout take the long path. In mode 2, dropping 125 and 135 moves length
22 to the short path and leaves 23 on the long path. Raising the cutoff
to 22 changes both 21-key traces while preserving output. All eleven
displacement mutations rejected. Two fresh builds produced identical
logs with 13 passing crate tests per run. Assignment make verify passed
before additions. Shared catalogue-check failed at tools/byte_progress.py
line 390 with Comparison evidence must be hash-pinned.

## Remaining gaps

Replace node115-exchange-begin-block-keyset-collect-22c06b0 and
node115-exchange-begin-block-keyset-find-294c650 using linked hex,
exchange attribution and zero residual fields. No new denominator or
gate. Source types remain representative. Allocator internals, unwind
execution, large trees and whole exchange identity remain open. Next
test scratch allocation and release across 512/513 entries, including
allocation failure and the change in drift mode at 65.
