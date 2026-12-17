# RE-005 #3912 · SetGlobalOracleKindMap owned tuple writer

Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs. Action-wire caller, foundation / vendored-crates allocation
for the rmp-serde 1.3.0 generic. Static comparison on base 92966d3548
with [LiquidateAction control dependencies](../RE-005-i3912-liquidate-rmp/).

## Evidence

The owned collection at 0x52f8b90 loads SetGlobalOracleKindMap from
0x91b7a7 at 0x52f8c77 and calls the writer at 0x52f8c8b. The borrowed
collection at 0x52f63a0 calls it at 0x52f6635 on its temporary buffer.
The writer spans 0x52fd7f0..0x52fd989. At 0x52fd846 it writes 0x92.
The tests at 0x52fd851 and 0x52fd882 compare offsets 0 and 24 with
the high-bit sentinel. Missing entries emit nil (0xc0), present ones
pass pointer and length at +8/+16 and +32/+40 to 0x57cf5d0. The
reserved name _ExtStruct reaches the expected i8 and bytes error.

The [probe](pair.rs) uses two optional strings. The SetGlobal model
in src/node115-alt-trading-action-serialize/src/payloads.rs uses two
optional DecimalString values. This result supports the wire shape.
It does not establish decimal validation or nominal type identity.

## Implementation and comparison

The control emits two 362-byte wrappers with calls to serialize_element.
In a disposable copy of the vendored crate the [build](build.sh)
adds only #[inline(always)] to Tuple::serialize_element. This tests an
inlining hypothesis and makes no claim about original annotations.
Both builds yield the same [unlinked code](unlinked.bin), [placed
code](bodies.bin), [comparison](comparison.json) and [log](offline.log).

[Comparator](compare_pair.py) hides all 409 bytes with zeros and then FF.
The separate three-string writer at 0x52fb6f0 gives the string,
tuple end and reserve destinations and the error literal. Use
S - P - 4 on six PLT32 fields and one PC32, checking all 21 literal
bytes. Unlinked equality is 387/409, fixed equality 381/381 and placed
equality 409/409 with no masks. Seven field flips and one opcode flip
fail. All 12 decoded CFI rows agree. Neither side has an LSDA.

## Reproduce

Linux x86-64, rustc/Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7,
binutils 2.42. From repository root with fresh outputs, reuse the locked
offline control rlibs if present. The probe uses opt-level 3, ThinLTO,
overflow checks and three codegen units. No target or probe execution.

```sh
P=research/work-items/RE-005-i3912-oracle-pair-owned
L=research/work-items/RE-005-i3912-liquidate-rmp
python3 "$L/liquidate.py" work/stable9-control --build --control
for b in a b control; do
  bash "$P/build.sh" work/stable9-control work/oracle11-$b "$b"
done
for b in a b; do
  python3 "$P/compare_pair.py" work/oracle11-$b >work/oracle-$b.log
done
diff -u work/oracle-a.log work/oracle-b.log
python3 "$P/compare_pair.py" work/oracle11-control --control >>work/oracle-a.log
diff -u "$P/offline.log" work/oracle-a.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/compare_pair.py" work/oracle11-a --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

One relocation-qualified and one unmatched across
both modes. Only the owned comparison is registered. Borrowed 0x52f16b0
has 771 bytes vs 436, including two capacity checks at 0x52f1709 and
0x52f1712. The [fallible writer follow-up](../RE-005-i3912-oracle-pair-fallible/)
reproduces both growth paths in a different build. In this build the 324-byte tuple end and 142-byte reserve
agree outside relocations, but the string writer measures 532 vs 650.
Nested placements, encoded CFI, vtables and ELF identity remain open.
No gate change.

## Registration

The registry uses [compiler output](unlinked.bin) and the original ELF
relocations in [comparison.json](comparison.json). The single measured function
qualifies outside relocation fields and differs in raw bytes. Predictions in [bodies.bin](bodies.bin) use other #115 addresses
and serve only as diagnostics. No gate change.
