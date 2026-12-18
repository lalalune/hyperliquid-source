# RE-005 #3912 · SetGlobalOracleKindMap with fallible reservation

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, static only. Action-wire caller, foundation / vendored-crates
registration. Reference 34abd96e43. Does the serializer behind the
[436-byte miss](../RE-005-i3912-oracle-pair-owned/) use the same pair
shape when writes can fail during growth?

## Evidence

In the collection starting at 0x52f63a0, 0x52f6487 loads
SetGlobalOracleKindMap from 0x91b7a7. Calls at 0x52f649b, 0x52f64e1
and 0x52f65f5 reach the .text FDE [0x52f16b0, 0x52f19b3).
At 0x52f1709 and 0x52f1712 the same 49 39 f5 compares capacity
with length. Equality takes different edges to 0x52f1812 and
0x52f1880. The first path tries to grow, using at least eight bytes.
Failure detected at 0x52f1840 leads to a returned error containing 0x2600000003.
After success the code compares capacity and length again before a
possible call to 0x5963a10. A normal append emits 0x92. Each slot
at +0 and +24 uses the high-bit sentinel for nil (0xc0), otherwise
passes the following pointer and length to 0x57cf860. The reserved
_ExtStruct path references the error text at 0x9205ed.

## Implementation and comparison

[Probe](pair.rs) instantiates to_vec and to_vec_named on a newtype
over two optional strings. rmp-serde 1.3.0 uses its FallibleWriter,
which calls try_reserve before extend_from_slice and maps failure
to OutOfMemory. This supports the two checks and wire layout. The
nominal types and original compiler attributes remain unknown.
[Build](build.sh) uses disposable copies of vendored sources. The
unmodified control emits 359 bytes. Inlining Tuple::serialize_element
alone gives 627 bytes. Also inlining rmp 0.8.14 write_array_len gives
771 bytes with four codegen units. Changing both fields to required
strings produces 414 bytes. The extra Vec<u64> reserve keeps another
element size in the build.

Two builds give identical [compiler output](unlinked.bin) and
[report](comparison.json). One relocation-qualified, zero raw-equal,
zero unmatched for the selected build. 741/771 bytes agree directly
and 731/731 outside nine PLT32 and one PC32 fields, each four bytes
with addend -4. All 16 decoded CFI rows match. Neither side has LSDA.

[Comparator](compare_fallible.py) also replaces the whole measured body
with zeros and then FF. The tuple at 0x52fa910 provides three string
call sites, tuple end, two grow/reserve pairs and the same literal.
Both predictions agree using S - P - 4. [Predicted bytes](bodies.bin)
agree on 771/771 and receive no raw credit. Each field mutation,
first-opcode mutation and truncation fails. See [offline log](offline.log).

## Reproduce

Linux x86-64, Rust 1.95.0, ThinLTO, opt-level 3, overflow checks on.
Use the locked control rlibs from the LiquidateAction packet. Neither
the captured ELF nor the probe runs. From repository root with fresh
output directories, Python 3.12, Capstone 5 and binutils 2.42.

```sh
P=research/work-items/RE-005-i3912-oracle-pair-fallible
L=research/work-items/RE-005-i3912-liquidate-rmp
python3 "$L/liquidate.py" work/stable9-control --build --control
for mode in a b plain control required; do
  bash "$P/build.sh" work/stable9-control work/or12-$mode "$mode"
done
for mode in a b; do
  python3 "$P/compare_fallible.py" work/or12-$mode >work/fall-$mode.log
done
diff -u work/fall-{a,b}.log
for mode in plain control required; do
  python3 "$P/compare_fallible.py" work/or12-$mode --control "$mode" >>work/fall-a.log
done
diff -u "$P/offline.log" work/fall-a.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/compare_fallible.py" work/or12-a --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

finish_grow and reserve match outside relocations at 233 and 142 bytes.
The local write_str is 1,117 vs 1,201 bytes and tuple end 679 vs 489.
Next isolate the tuple-end buffer flush and compare its growth calls.
No helper credit, nested relocation, vtable, encoded unwind, whole-ELF
or full-component identity claim. No gate change.
