# RE-001 #3906 · Two integer map visitors under 0x2943460

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. The [integer probe](../RE-001-node115-foundation-unvalidated-integer-rows/)
excluded two JSON visitors against different, longer functions. Which
callers use those layouts here, and can the visitor distinguish a zero
restriction?

## Observations

ELF VAs and half-open FDE ranges. Each parent calls the corresponding
visitor via a different dispatcher. Both visitors read a key at 0x1db99f0
and place the value at offset 24 of a 32-byte row.

| Call in 0x2943460 | Dispatcher / site | Visitor FDE | Value reader | Store | Builder |
|---|---|---|---|---|---|
| 0x294414e | 0x2d99320 / 0x2d99555 | 0x27a3730..0x27a3a54 | 0x1d77470 | 0x27a379f dword | 0x2da4e70 |
| 0x2944063 | 0x2d58620 / 0x2d58855 | 0x27a3f90..0x27a4263 | 0x1d772e0 | 0x27a3fea qword | 0x2d9ebd0 |

At 0x1d775c4 the narrow reader loads 0x6436110. Its RELATIVE
slot +24 gives 0x26a1680. The formatter passes 13 bytes from
0x9451ad, `a nonzero u32`. At 0x1d773e9 the wide reader loads
0x6434a30. Slot +24 gives 0x26a1720 and three bytes at 0x94518c,
`u64`. [census.py](census.py) follows the corresponding object
relocations through the vtables and both Expected::fmt definitions
to their literals. These types also agree with the separate
[compact builder comparisons](../RE-001-node115-compact-builders-2da4e70/).

## Implementation and comparison

[build.sh](build.sh) instantiates the existing MIT row_reads visitor
with a wrapped String key and wrapped NonZeroU32 or u64 values.
The original plain u32 control gives identical narrow visitor bytes,
but a 387-byte reader against 419. The diagnostic distinguishes the
nonzero case. The NonZeroU32 reader has the expected length but
120 unmasked differences. The wide reader qualifies with 343/389
raw bytes. Neither reader receives credit. Wrapper names and the
full scope of the parent remain inferred.

| Visitor | Raw equal | Equal outside relocations | Four-byte fields | Equal LSDA bytes |
|---|---|---|---|---|
| 0x27a3730 | 734/804 | 732/732 | 18 | 48 |
| 0x27a3f90 | 653/723 | 651/651 | 18 | 52 |

Both builds agree on 32 row_reads objects and one serde_core object.
[bodies.bin](bodies.bin) keeps both unmodified bodies. [census.json](census.json)
records every raw difference, field, linked destination, helper size
and CFI and LSDA comparison. Only PC32, PLT32 and GOTPCREL fields with
addend -4 are masked. FDE instructions and LSDA bytes agree. Neither
body is raw-equal. Each mask admits only its own FDE. Substituting the
sibling value reader, growth slot, builder or either Vec cleanup call
passes masking but fails destination checks. In particular 0x64e67f8
and 0x64e6750 both point to 0x43bbe20. The checker rejects 12,216
single-bit changes, one-byte shifts and length changes by one.

Both paths reference the 13 bytes `duplicate key` at 0x5f7454.
The custom error and vector cleanup bodies qualify outside fields.
The [log](offline.log) retains mismatches for the key reader (491/265
source/target), growth (88/100), peek_error (207/102) and both builders
(457/424). The overflow Location at 0x64229e8 has a different path and
line (read.rs 597 vs 570, both column 9). No recursive helper, CIE,
personality, complete data or vtable closure, final link or gate claim.
Next isolate the narrow reader's block ordering around 0x1d77533.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Use fresh directories.
No executable under comparison is run.

```sh
set -eu
p=research/work-items/RE-001-node115-foundation-unvalidated-integer-rows
d=research/work-items/RE-001-foundation-vote-integer-json
for i in a b; do
  taskset -c 0-4 bash "$p/build.sh" work/ints74$i
  taskset -c 0-4 bash "$d/build.sh" work/nz74$i work/ints74$i
done
python3 -B "$d/census.py" work/nz74a work/nz74b work/ints74a >work/ints74.log
cmp "$d/offline.log" work/ints74.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27a3730 --stop-address=0x27a3a54 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x27a3f90 --stop-address=0x27a4263 artifacts/node/115/hl-node
```

Use --write on the census command to regenerate the JSON and bodies.
Register once with `python3 -B "$d/register.py"` then `make catalogue`.
