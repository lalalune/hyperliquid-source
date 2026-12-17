# RE-005 #3912 · UnvalidatedCollection integer vector writers

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire map entries call two rmp-serde 1.3.0 specializations.
Allocation is foundation / vendored-crates. Static only. Base 92966d3548
plus the [asset-set comparison](../RE-005-i3912-asset-set-rmp/)
and [LiquidateAction harness](../RE-005-i3912-liquidate-rmp/).

## Evidence

The map entry FDEs at 0x530b3a0 and 0x530b5b0 load the 21 bytes
`UnvalidatedCollection` at 0x935e60. Calls at 0x530b436 and 0x530b646
select 0x52f81d0 and 0x52f2d00 respectively. Both buffered paths
call 0x52f81d0 (0x530b461 and 0x530b671). The
[RE-015 model](../RE-015-rmp-seq-wide-115/) is earlier evidence
for the sequence family. This packet compares independently compiled
Rust and accounts for the complete functions including cleanup.

In the first function, 0x52f820d and 0x52f8211 read the vector
pointer and length from +8 and +16. The high 32 bits of length
select the buffered path for counts above u32::MAX. The serializer
byte at +28 (+12 for borrowed) and nonempty input select special
first-element handling. At 0x52f82d0 the loop loads eight bytes
and at 0x52f82ee advances by eight. The borrowed function calls
0x57d00b0 for ordinary uint writes but 0x57cfd20 on a temporary
owned buffer. Reserved name _ExtStruct reaches the expected tuple
error. These instructions support a vector of unsigned 64-bit
values. The [probe](vec.rs) uses a newtype. The original type
name and whether this wrapper is unique remain unknown.

## Implementation and comparison

The [comparator](compare_vec.py) uses the independent Cancel sequence
writers 0x52f91b0 and 0x52f6790 for array, end, allocator, cleanup,
error, data and unwind destinations. Calls at 0x52f5590 and
0x52f75f0 supply the uint functions. No dependency on the asset-set
writers' predicted fields. Both 850-byte spans are hidden with 00
and FF during prediction. Compare the five RELATIVE addends and
the 14 error bytes. The 14 compiler relocations per function each
use S - P - 4 with the GOT slot as S for GOTPCREL. No other changes.

| Complete FDE | Unplaced equal | Fixed equal | Placed equal |
| --- | ---: | ---: | ---: |
| 0x52f81d0..0x52f8522 | 802 | 794/794 | 850/850 |
| 0x52f2d00..0x52f3052 | 800 | 794/794 | 850/850 |

Two builds reproduce the [unlinked bodies](unlinked.bin),
[placements and helper comparisons](comparison.json), [placed bodies](bodies.bin)
and [log](offline.log). Both placement predictions agree. Swapping writers fails at +82, +420, +425 and +435.
Changing the element to u32 retains both sizes but changes ten fixed bytes
in each. All 28 single-field flips and both opcode flips fail. Each
function has 16 equal decoded CFI rows and seven equal LSDA call
sites with all 44 LSDA bytes equal.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, binutils 2.42 and
rustc/Cargo 1.95.0. Reuse the locked offline control rlibs if present.
[Build options](build.sh) include ThinLTO, overflow checks, opt-level 3
and three codegen units. Start from the repository root with fresh
output directories. No compiled probe or captured binary is run.

```sh
P=research/work-items/RE-005-i3912-u64-vec-rmp
L=research/work-items/RE-005-i3912-liquidate-rmp
python3 "$L/liquidate.py" work/stable9-control --build --control
for b in one two narrow; do
  bash "$P/build.sh" work/stable9-control work/v11-$b "$b"
done
for b in one two; do
  python3 "$P/compare_vec.py" work/v11-$b >work/vec-$b.log
done
diff -u work/vec-one.log work/vec-two.log
python3 "$P/compare_vec.py" work/v11-narrow --narrow >>work/vec-one.log
diff -u "$P/offline.log" work/vec-one.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/compare_vec.py" work/v11-one --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

Only the owned array header matches outside relocations in this build.
The borrowed array header measures 294 vs 735 bytes, uint helpers
926 vs 901 and 825 vs 405, sequence ends 289 vs 298 and 290 vs 446.
Next compare how the borrowed end handles the temporary buffer across
codegen partitions. Nested function placement, GOT pointee code, panic
location contents, encoded CFI, vtables and integrated ELF identity
remain open. No gate change.

## Registration

The registry uses [compiler output](unlinked.bin) and the original ELF
relocations in [comparison.json](comparison.json). Both measured functions
qualify outside relocation fields and differ in raw bytes. Predictions in [bodies.bin](bodies.bin) use other #115 addresses
and serve only as diagnostics. No gate change.
