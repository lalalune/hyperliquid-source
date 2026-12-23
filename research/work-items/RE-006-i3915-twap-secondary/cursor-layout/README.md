# RE-006 #3915 · TWAP tree cursor layout

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 912fd88bac43575d6e22ded85b8342789de5a8d7. MIT replay.
Can the actual Alt and Live Rust layouts reproduce both complete
dying_next functions and their first unwind transition?

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.32, Capstone
5.0.7 and rustc 1.95.0 on Linux x86-64. Only host fixtures execute.

```sh
p=research/work-items/RE-006-i3915-twap-secondary
d=$p/cursor-layout
mkdir -p work
PYTHONPATH=work/elf3915:$p/ring-call-closure:$p/removal-unwind:$p/demotion-thin python3 -Bu "$d/cursor.py"
t=$(mktemp -d work/tests3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$p/secondary.rs" "$p/demotion-thin/boundary.rs" >"$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to regenerate cursor.json. Source hashes are in cursor.py.
The object-only build repeats [demotion-thin](../demotion-thin/README.md)
with only codegen-units changed from 16 to 2. Edition 2024, -O, ThinLTO,
overflow checks, save-temps and v0. No Cargo or final link.

## Evidence and comparison

[Earlier callers](../demotion-thin/comparison.json) link removals at
0x4ddcd70 and 0x4ddbc50 to the Alt cursor and 0x4dde450 and 0x4ddfa30
to Live, directly and through their collectors. Match compiler symbols
up to the ThinLTO suffix across builds. Complete .eh_frame extents in
ELF VA are 0x51e11e0..0x51e158a and 0x51e78c0..0x51e7c6a, exclusive.
At +47 the old 4885ff0f8597000000 becomes 4885ff0f8403010000.
The null check now jumps to +0x13b. The first pop at +705 agrees
with the CFI advance from +11 by 0x2b6, resolving the earlier
[872 versus 705](../removal-unwind/offline.log) discrepancy.

[cursor.json](cursor.json) contains target and unplaced bytes, raw
differences, all ELF fields and destinations, CIE, FDE and exception
tables. Across two builds 1,812/1,876 bytes agree raw and all agree
after placing 12 GOTPCREL and four PC32 fields at destination minus
four minus field VA. No masks. Prior 770 and 771 non-field mismatches
are both zero. Both 80-byte FDEs, shared 32-byte CIE and two 20-byte
exception tables agree after placing the CIE distance, PC, LSDA and
personality reference. Every byte low-bit flip and each destination
shift by eight breaks equality. See offline.log and tests.log for
rebuilds and six tests including demotion boundaries, hits and misses.

## Limitations

Foundation already records both extents under node115-w20-sysroot-mono.
No new registration or gate. The two-unit build does not retain the
same separate caller functions. No joint caller identity, allocator,
panic implementation, vtable or whole-ELF claim. Next compare the
actual compiler Location records and resolve both GOT slots.
