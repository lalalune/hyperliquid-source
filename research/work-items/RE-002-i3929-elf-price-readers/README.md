# RE-002 #3929 · Nonzero prices behind 0x642e378, 0x642e398 and 0x642e3f8

Assets, RR04. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 8601f56194. All addresses are ELF VAs, ends exclusive.
Static comparison only. Can the same Rust build reproduce the price
reader and the two signed-input errors returning the tag in eax?

## Observations

| Reader | End | Caller FDE start | Call site | visit_seq | Expected |
|---|---|---|---|---|---|
| 0x269c160 | 0x269c79e | 0x1d6e080 | 0x1d6e0ba | 0x23bd270 | 0x642e398 |
| 0x269c7a0 | 0x269cdde | 0x1d71700 | 0x1d7173a | 0x23bcc40 | 0x642e378 |
| 0x269ce60 | 0x269d49e | 0x1d71d60 | 0x1d71d9a | 0x23bce90 | 0x642e3f8 |

The two reader fields at +766 and +1105 and the sequence field at
+168 select the same 32-byte vtable per row. Each compiled table has
words 0, 0, 1 and one absolute relocation at +24. The target RELATIVE
addend at that slot is 0x2420690. The compiled formatter matches its
141-byte FDE outside seven fields. The template at 0x43cec5 identifies
NonZeroU64 for PxPriv. These three tables are part of the
[family comparison](../RE-002-i3929-elf-quantity-tables/).

The three readers share branches for invalid prices. Field +1471 calls
0x23bcba0 on failed conversion to u64. Field +548 calls 0x23bcbf0 for
a zero after signed conversion. Field +1434 calls 0x23bd330 for an
unsigned zero. The respective templates at 0x44d852, 0x446e69 and
0x4379e7 agree with the compiled objects. Both 70-byte signed handlers
return the error in rdx and set eax to one. The 62-byte unsigned
handler returns the error in rax. All three call 0x2e324f0. See also
[RE-004](../RE-004-i3908-assets-priv-qty-serde-errors/).

## Implementation and comparison

[build.sh](build.sh) specializes the MIT
[vaults probe](../RE-010-i3925-vaults-ntl-json/) with the
[nonzero visitor](../RE-004-node115-priv-qty-visitors/) in the
[JSON struct harness](../RE-002-node115-elf-json-struct-readers/).
The scratch lock uses vendored serde_json 1.0.152, remapped to the
observed source path. Rust 1.95.0, LLVM 22.1.2, O3, ThinLTO, overflow
checks and 16 units. Only post-LTO objects are used. The two wrapper
names, harness default of one and extra io drop users are build choices.
No claim about production defaults, public names or original crate layout.

The first trial with the vaults probe's 1.0.154 and the existing closures
gave 1,592 bytes. The target has two extra three-byte moves from rdx.
The next probe kept the two Result-returning functions addressable,
giving 1,598 bytes. Formatting the borrowed argument itself produced
77-byte helpers. Formatting its underlying integer gave 70 and recovered
both full helpers. The final pair of builds reproduces the readers,
handlers, sequence visitors, formatter and three 24-byte Location
objects together. The latter select read.rs 570:9, de.rs 1434:17 and
1445:17. The six RELRO objects match over 168 bytes including 48
checked relocation bytes. No additional data, helper or caller credit.

[records.json](records.json) indexes unplaced [body.bin](body.bin)
and every four-byte PC32, PLT32 and GOTPCREL mask with original symbol,
offset, addend and observed destination. One source shape is used for
three disjoint full FDEs, 4,324/4,794 raw-equal and 4,290/4,290 equal
outside 126 fields. Only those three reader extents enter fp-assets.
The allocation follows the local newtype and private quantity visitor.
No source identity, denominator or acceptance gate is inferred.

[offline.log](offline.log) gives caller instructions, raw hashes, FDE
bounds, field offsets, switch entries and direct references. The checker
rejects shifted literals and switch bases, wrong extent, changed opcode,
missing RELATIVE, wrong addend and altered non-slot data. Flipping a bit in each of six masked fields per reader passes the
masked comparison and changes its decoded destination. Swapping the
two signed helpers passes the instruction mask and fails the template
and Display checks. The 1,638-byte
price reader at 0x3f0f350 fails this model. A separate second-area
probe retaining the error tags produced 1,604 bytes there. Next check
the duplicated number dispatch and validation paths in that group.

Of 28 distinct matched functions, 22 frames agree and six differ in
padding, including the three readers. This build misses peek_error
0x1d75420 (102 vs 207), error 0x1d77b20 (71 vs 207), parse_str
0x5c56b60 (619 vs 1069) and io drop 0x26ae520 (206 vs 160). The
checker independently verifies the four earlier placed bodies against
the complete target FDEs. Transitive calls, allocator, unwind runtime,
exception tables and final linking remain open.

## Replay

Run from the repository root on Linux x86-64 with Python 3.12 and
Capstone 5. The checker adapts the quantity-table reader comparison.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-price-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/priceA work/priceB; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" --check >"$d.log"
    cmp "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
```
