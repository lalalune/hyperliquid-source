# RE-001 #11358 · Referrer pivot helper linkage

Foundation / node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d2e976f67f842833fbdc774093ad8c552bf6cd3.

## Evidence

Change types: non-ui

Proof of change: the partition packet identified two calls to a registered
sysroot window with unresolved source displacements. Independent pivot.rs
now reproduces that entire helper at its observed link layout. Calls from
ELF VAs 0x4e73dd9 and 0x4e914b9 enter 0x4e66000..0x4e660cb exclusive.
FDE header at file 0xf2da70, text file offset VA minus 4096.
The three E8 calls reenter the same body. R12 from 0x4e66076 serves
both register calls, and the third comparison uses the same RIP-relative
slot directly. The target imports memcmp@GLIBC_2.2.5 at 0x64dfb50.
The probe imports unversioned memcmp there. No libc body comparison.

## Reproduce

Test results: from repository root with assertions enabled, Python 3.12,
Capstone 5, Rust 1.95.0 and GNU binutils 2.42. No Cargo dependencies.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-pivot-link
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

Runtime logs: trace.txt contains versions, decoded bytes, complete linked
symbols and mismatch offsets. replay.py specifies every build command.
Temporary objects and shared libraries under work/ are never executed.

## Implementation and comparison

The probe represents a row by its 20-byte key plus 60 opaque bytes.
For width >= 8 each input becomes the selected row of a subproblem
with relative row numbers 0, 4q and 7q where q = floor(width/8).
The final sign XOR branches select one original pointer. No payload
comparison or write. The exported wrapper retains a private function
and is excluded from comparison.

Writing the threshold as width >= 8 produced CMP 7 / JBE (201/203).
Testing the shifted width produced CMP 8 / JB and 203/203 twice.
GNU ld places .text and .got at observed addresses, with no patches
or masks. Moving the slot eight bytes changes offsets 121 and 172.
Single-bit changes to self-call displacement, key length and conditional
move each fail equality.

## Results and limitations

Controller candidate for raw upgrade of node115-sysroot-btree-sort-w1-4e66000
using this separate build. Zero new extent. Link placement is supplied,
not recovered from the node build. No full ELF, unwind identity, runtime
or acceptance claim. Next check pointer identity through both caller
paths at the 64-row threshold.
