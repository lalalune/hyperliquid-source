# RE-006 #3915 · Link the lower Tif writer through its callers

Component orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 435cc5d468. Can all nine operands be placed without reading their
displacements as the layout? Static analysis only. No gate change.

## Evidence

All addresses and offsets below are hex ELF VAs or offsets within a
function. The single .text FDE at 25da9d0..25daaaa (end exclusive)
has calls into it from 2598f40+2fc and 260cdc0+87. The latter follows
the tag-five null branch in the [optional field](../RE-006-book-fields-260cdc0/).
Only tags zero through four index the enum table in valid Rust inputs.

The [prior implementation](../RE-006-i3915-lower-tif-json/) retains the
unlinked bytes, raw differences, literal checks, helper models, and
53 controls. Its original verdict is 182/218 raw and 182/182 outside
relocations. Two fresh builds reproduce those bytes. Among complete
target FDEs of that length only this body matches outside object RELAs.

## Implementation and comparison

[link.py](link.py) uses these target-assisted layout inferences.

* Read the five PC32 entries from the Rust object. Subtracting each
  slot offset from its addend gives offsets 36, 64, 4d, 56, 3f into the
  compiled writer. Only one four-byte-aligned location in .rodata,
  5f004c, equals all five computed displacements from the table base.
  This resolves the text operand at +29 and checks all 20 table bytes.
* The contiguous names in discriminant order occur four times. Both
  2598f40+2aa and 25dd560+3a1 reference the key `tif` at 5f14a3.
  Only the block at 5f145e precedes that key with the intervening bytes
  `variant index 0 <= i < 5Token`. Match the five literal sections by
  content, including the two market variants of lengths 14 and 17.
* Bind the escape call from 2598f40+17c and both growth calls from
  2598f40+13c, cross-checked for growth at 260cdc0+e3. The independent
  helper models have lengths 834 and 360 versus 552 and 142 at 25bf330
  and 231e050. Their bodies remain outside the claim.

Apply S−4−P to six PC32 and three PLT32 text fields. The final comparison
has no masks and equals all 218 bytes. The zR CIE at ca6ed8 and 44-byte
FDE at d2b5ec match after frame placement with no padding change or LSDA.
[offline.log](offline.log) includes both frames and the table bytes.
[records.json](records.json) records decimal operand offsets. Each build
rejects all 119 alternative table orders, three alternate pools, nine
one-byte destination shifts, 218 individual bit changes and four frame
mutations. The existing window ID is retained with zero added extents.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33, Capstone 5.0.7
and rustc 1.95.0 (59807616e), Linux x86-64. The existing locked MIT
crate uses release optimization, overflow checks and one CGU. The script
runs offline Cargo rustc with --emit=obj, PIE relocations and v0 symbols.
Only the independent model tests execute.

~~~sh
p=research/work-items/RE-006-book-tif-25da9d0
b=research/work-items/RE-006-i3915-lower-tif-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd "$b" && sha256sum -c MANIFEST.sha256)
python3 -B "$b/verify.py"
cargo +1.95.0 test -j 3 --offline --locked --manifest-path "$b/Cargo.toml" --target-dir work/i150/tests
python3 -B "$p/link.py" >work/tif-replay.log
cmp "$p/offline.log" work/tif-replay.log
~~~

Use --write to regenerate records, --register for the existing orderbook
registrar, then make catalogue. This local layout does not establish
global link order, transitive helper, vtable, whole-data or ELF identity.
Next check the 2599c00 order-core field writer called at 25dc2b0+4d7.
