# RE-009 #3923 | Which pair drops run when history conversion or insertion unwinds?

Component abci, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 33442bde49 and the sibling [entry model](../RE-009-node115-abci-history-entry-cleanup/README.md).
Static comparison only. No gate change.

## Evidence

[compiled.json](compiled.json) records 17 direct calls with instructions,
bytes and enclosing FDE ranges in ELF VAs. Starting at the history record
copy 0x2754c70, both the insert path through 0x2dbe650 and the pop path
through 0x2dd0070 reach collection 0x2373100. Its cleanup at 0x23733ac
calls 0x22ffd20. Both the ordinary and landing-pad loops in that Vec drop
call 0x22fbda0. In contrast, 0x2dbe824 and 0x2dbe837 lead through
0x24befa0 and 0x24fed70 to 0x24aaaa0. The latter pair drop is also
called by both loops of second-slice cleanup 0x24b1570.

| Pair drop, complete .text FDE | CGUs | Equal raw | Equal outside RELA | Four-byte field offsets |
|---|---:|---:|---:|---|
| 0x22fbda0..0x22fbe78 | 5 | 195/216 | 192/192 | 40,51,167,198,206,212 |
| 0x24aaaa0..0x24aab78 | 4 | 192/216 | 192/192 | 27,51,167,198,206,212 |

The pair tests +0x18 for the signed minimum niche, skips an empty
allocation, and releases capacity times 40 bytes for nonempty compact
storage. The first body lays out sdallocx before the tree branch and the
second reverses those blocks. Both reach the same 0x246e590 tree drop.
The member tree uses +0x38, +0x40, +0x48 and calls 0x2447f90 with cleanup
through 0x246e3a0. These offsets are eight bytes past the corresponding
entry fields. This is consistent with the u64 key and 72-byte value
moved at 0x237327c..0x23732b8. The application names and key type are
inferred. The destructor alone cannot discriminate key types of equal layout.

## Implementation and comparison

[paired.rs](paired.rs) instantiates tuple, slice and Vec destruction with
Rust 1.95.0 std and the existing allocator probe. No Cargo dependencies.
Two clean builds per configuration agree on full STT_FUNC bytes, symbols
and RELA. Different codegen unit counts reproduce the two layouts, so
this is not a single build. The two parent helpers qualify in the same
builds as their respective pair drops (168/168 and 84/84). They and
0x246e3a0 (135/135) already have coverage and are excluded from credit.

Only compiler PLT32 and GOTPCREL fields are masked. The verifier checks
every destination against the compiler symbol, including RELATIVE slots
for sdallocx and panic_in_cleanup and the PLT import for _Unwind_Resume.
The sibling frame verifier checks the CIE personality, FDE references
and entire 32-byte LSDA for each pair. Only CIE [19,23) and FDE [4,12)
and [17,21) address fields are resolved separately. No vtable loads or
jump tables occur in either pair drop. Swapping the two equal-length
bodies fails at 27 non-relocation bytes each way. Opcode and displacement
mutations test the comparison and operand readback separately.

## Reproduce

Run at repository root on Linux x86-64. [offline.log](offline.log)
records versions and results. The verifier uses `rustc +1.95.0 --edition=2024
-Copt-level=3 -Coverflow-checks=yes -Awarnings -Clto=thin -Ccodegen-units=N
--emit=obj` with N equal to 5 and 4. No captured code runs.

```sh
D=research/work-items/RE-009-node115-abci-history-pair-cleanup
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Limits

0 raw-equal, 2 relocation-qualified, 0 unmatched of 2 selected Rust core
windows (432 bytes). No first-party byte claim. 0x246e590 and 0x2447f90
are destination-bound only in these builds. The latter qualifies with
two CGUs in the sibling packet. Allocator, unwinder and personality
implementations, linked data and whole-component identity remain open.
Next isolate the inlined iterator drop on 0x2373100's allocation failure.
