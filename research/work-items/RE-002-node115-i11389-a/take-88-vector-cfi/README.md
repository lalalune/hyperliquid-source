# RE-002 #11389 · Can unwind metadata select the address vector destructor?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f68524208916b9d5e3ce5285c0bb95a67542edbf. Static linked ELF VAs.

## Evidence

The [Output model](../take-88-vector-pad/README.md) finds two
same-symbol sections for 0x2ee9260..0x2ee92bc. Earlier frame work
covered the slice at 0x2ee8820 called from 0x2ee9273. This packet
checks the vector frame itself, including the losing section. Both
objects give the same results in each of two fresh builds.

| Record | VA | Raw equal | Placed equal |
|---|---|---:|---:|
| zPLR CIE | 0x103d604 | 28/32 | 32/32 |
| vector FDE | 0x11bcab8 | 49/60 | 60/60 |
| call-site table | 0x28fa10 | 12/12 | 12/12 |

## Implementation and comparison

Resolve each .rela.eh_frame text reference inside its own object.
Both raw FDEs describe 92 bytes but point back 240 and 36 bytes
respectively to the local CIE. Recompute that distance at +4.
Apply zero-addend R_X86_64_PC32 at FDE +8 for code and +17 for the
exception table, and at CIE +19 for DW.ref.rust_eh_personality.
Slot 0x64efa28 has R_X86_64_RELATIVE addend 0x5cad7b0. This binds
the slot using target layout and leaves personality code open.
No masks, padding edits or record truncation. Re-encode the eight
header bytes at 0xbf2ffc from index 43190 relative to 0xb9ea40.
The zero buffer is scratch space, excluded from compiler counts.

The placed records reject each field omission, a shifted LSDA and
one bit flip per byte. Reapply the same four code relocations to
each candidate. Unit 0 differs at offsets 7,26,60,63,86 while unit
3 agrees throughout. Frame equality cannot distinguish these bodies.

## Reproduce

Run from root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
binutils 2.42, rustc 1.95.0 (59807616e). The script first replays
the sibling log including its local Rust tests. It builds two more
object sets with -O, overflow checks and four CGUs. No captured
code executes. Raw fields, object hashes and controls are in offline.log.

    make fde-index
    d=research/work-items/RE-002-node115-i11389-a/take-88-vector-cfi
    python3 "$d/compare.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Results and limitations

One vector FDE validated. Shared CIE and header are layout checks.
No new code window, registry edit or gate. The original type and
compiler partition remain unknown. Next compare the outer caller's
cleanup ranges with the ownership transfers into sorting and Take.
