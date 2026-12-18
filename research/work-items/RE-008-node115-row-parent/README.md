# RE-008 / #3926 · What owns the 212-byte row cleanup parents?

Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference adea645021e73ab9e2fce2ea1b44d864579c820d. The
[consensus inventory](../RE-008-node115-consensus-mapped-inventory/inventory.tsv)
lists 0x2c82830 by bracketing. This follows the
[row helper comparison](../RE-008-node115-server-row-cleanup/README.md)
through both complete parents, their immediate callers and unwind edges.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0
(LLVM 22.1.2), Python 3.12, pyelftools 0.33 and GNU binutils.

```sh
d=research/work-items/RE-008-node115-row-parent
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/row-parent.log
cmp "$d/offline.log" work/row-parent.log
objdump -d -Mintel --start-address=0x2c82830 --stop-address=0x2c82904 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2c9a120 --stop-address=0x2c9a1c1 artifacts/node/115/hl-node
```

[build.sh](build.sh) uses the locked offline links-drop dependency cache
and builds [model.rs](model.rs) twice from scratch with the allocator in
the downstream crate. It reuses the MIT [Wv layout probe](../RE-008-node115-consensus-nested-future-drop-bytes/up/src/lib.rs).
A second harness [driver.rs](driver.rs) compiles the existing MIT
[Liner](../../../src/node115-base/src/liner.rs) with a ThinLTO import
limit of 5. Both probes emit objects only. [compare.py](compare.py) checks
STT_FUNC sizes, section spans, target FDEs, all object RELAs and placed
bytes. [offline.log](offline.log) records hashes, relocation fields, frame
bytes and controls. No captured executable runs.

## Observed paths

Each entry in the first column references the same Rust Location
`node/src/hl_node.rs:444:17`. Its direct call reaches a registered
[node runtime drop](../RE-012-i3927-node-runtime-first-party-logic-wave11/README.md)
with calls at +192 and +784 to the same optional parent.

| Location-bearing FDE | E8 | 998-byte caller | Parent FDE, end exclusive |
|---|---|---|---|
| 0x2aeaef0..0x2af0654 | 0x2aef97b | 0x2aaf230 | 0x2a93cb0..0x2a93d84 |
| 0x2cb6500..0x2cbbbdf | 0x2cbaf55 | 0x2c95690 | 0x2c82830..0x2c82904 |

The parent skips a first word equal to INT64_MIN. Otherwise it calls
State on the base address. A negative word at +176 skips the remaining
work. For a nonnegative word the loop uses the count at +192 and pointer
at +184 to drop 168-byte rows, then releases the array if capacity is
nonzero. The exception table covers +19..+27 and sends unwinding to
+186, which calls Rows on base+176 and resumes. State in turn drops the
object at +72 before freeing a byte allocation at +0 and dropping a
registration at +24. Its exceptional path calls Wv at +24.

| Model | Copy A | Copy B | Bytes each | Raw equal each | Equal outside RELA each |
|---|---|---|---:|---:|---:|
| Option of Pending | 0x2a93cb0 | 0x2c82830 | 212 | 194 | 192/192 |
| Rows | 0x2abefc0 | 0x2ca2eb0 | 143 | 135 | 135/135 |
| State | 0x2ab4880 | 0x2c9a120 | 161 | 125 | 121/121 |
| Wv | 0x2ab9910 | 0x2c9d5b0 | 79 | 63 | 63/63 |
| Optional Liner | 0x2abbcc0 | 0x2c9f2c0 | 228 | 177 | 176/176 |
| Optional BufWriter of File | 0x2a96830 | 0x2c84a50 | 103 | 79 | 79/79 |

Twelve disjoint comparisons, zero raw-equal bodies, twelve relocation-qualified.
All 1,852 bytes agree when placing the 80 four-byte PLT32 or GOTPCREL
fields (addend −4) at the destinations listed in the comparator.
This checks bindings identified from #115. It does not predict link layout.
The allocator, registration and panic GOT slots resolve by RELATIVE,
close by GLOB_DAT and _Unwind_Resume by JUMP_SLOT.
The Wv copies and 0x1696730 share all four destinations, including
0x64e10a0 → 0x1570bf0, the [singleton removal](../RE-009-node115-owned-dir-lifetime/README.md).
This checks the previously unverified destinations on two storage twins.

State+72 points at the optional stream. Its high-bit sentinel
(INT64_MIN) skips release. Otherwise 0x14c3950 obtains the lazy file
writer, 0x1533e80 flushes and 0x14c4d00 drops a returned error. Both
buffer cleanup paths reach 0x2337a10 and close via 0x64dfe78. These
are the [foundation stream](../RE-001-node115-foundation-stream-release/README.md)
and [route writer](../RE-009-node115-route-writer-release/README.md)
call patterns with this pair's endpoints. A release can open a file
even before the first write. Using import limit 10 gives 139 bytes
instead of 228.

FDE sizes, ranges, augmentation lengths and CFI bytes agree, excluding
the CIE pointer, initial PC and LSDA reference. The five LSDA sections
per copy match at the target pointers. Rows has no LSDA. A single
codegen unit gives a 201-byte parent. Removing one empty Rows alternative
gives 228 bytes. The placed comparison rejects a low-bit flip at each
byte, both one-byte length errors and switching either parent helper to
the other copy.

## Interpretation and limits

The model reproduces layout and drop order. Nested is a stand-in for a
potentially unwinding 104-byte field. The State comparison binds its Nested call to the stream
entry at the same field offset. The separate Liner probe reproduces
that drop, without establishing what occupies the rest of the field.
Wv models the registration call boundary only. This is a comparison
across two harnesses, with no integrated link claim.
The original types, enum cardinality, allocator implementation, concrete
nested fields, CIE and whole ELF remain open.

The two 212-byte parents and two 228-byte stream drops are new
comparisons. The State, Wv and buffer pairs
already have registry entries and Rows has prior evidence. The observed
caller paths support a node-runtime context. A shared State callee in
consensus does not establish consensus ownership of the parents. No
registration or gate change. Can the construction paths identify the row payload
and the time fields following the optional stream?
