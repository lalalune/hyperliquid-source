# RE-005 #3912 · Five MessagePack reference-price writers

Component action-wire. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Verification base 3ab27147e4, serializer sources df04e8870d. Can Rust reproduce
both buffer forms of SetGlobal and ValidatorL1UpdateReferenceOracle,
including the different nesting of their scalar updates?

## Evidence

The [field survey](../RE-005-i3912-action-rmp-fields/operands.tsv) identifies
the call destinations. The [reference actions](../RE-005-node115-reference-actions/)
packet models the borrowed writers. This comparison checks complete FDEs
for both forms, with exclusive ends.

| Dispatcher | Index | Call | Payload | Raw equal | Equal outside relocations | Control length |
| --- | ---: | --- | --- | ---: | ---: | ---: |
| 0x2bce570 | 25 | 0x2bcf7ef | 0x27680c0..0x2768443 | 807/899 | 807/807 | 1026 |
| 0x2bcbbf0 | 25 | 0x2bcce6f | 0x27687b0..0x2768bb8 | 948/1032 | 948/948 | 1226 |
| 0x2bcbbf0 | 24 | 0x2bccee2 | 0x2769830..0x2769cb6 | 1058/1158 | 1058/1058 | 1527 |
| 0x2bce570 | 24 | 0x2bcf862 | 0x2769fd0..0x276a2c7 | 655/759 | 655/655 | 1158 |
| 0x36b3f80 | 24 | 0x36b5272 | 0x3c23cc0..0x3c2414c | 1091/1164 | 1072/1072 | 1158 |

The signed jump tables at 0x60974c, 0x6095dc and 0x79a0cc lead
101 bytes before each E8. Both arms add eight to RSI. Each has four
literal loads with lengths and a PLT32 call in the Rust object at the
corresponding offset. The type key selects SetGlobalAction (capital S)
for SetGlobal and validatorL1UpdateReferenceOracle for the other arm.
The rebuilt dispatchers have 10614 bytes versus 10613 for the
lower two and 10621 for 0x36b3f80. Only five distinct children enter
the registry here. No credit is taken for the 0x53d1170 twin.

At 0x27687d9 and 0x2769859 the header uses 0x85 and 0x84 respectively,
with bit 4 set for arrays. This includes the tag. SetGlobal passes its
first list to 0x2274420 and advances 24 bytes at 0x27688aa for the
second list. The validator writer passes both lists to 0x22742e0
and advances 32 bytes at 0x2769936. The borrowed counterparts use
0x2274a90 and 0x2278390. At 0x2769fd0 the scalarUpdates key precedes
a second map or array header. At 0x27680c0 usdtUsdcPx and nativePx
belong to the outer record. The named and unnamed paths keep both
positions, with nil for absent values.

## Implementation and comparison

[build.sh](build.sh) uses the MIT Action sources and locked RE-010
rmp 0.8.14 harness. All variants keep the [validator status](../RE-005-i3912-validator-status-rmp/)
build context, inline the two newtypes DecimalString and
UnvalidatedCollection and inline the nested ScalarUpdates serializer.
The prices and upper variants add an inline-never attribute to the main
serialize_newtype_struct in a scratch copy of vendored rmp-serde 1.3.0.
The unmodified library gives the first four negative lengths above.
The upper variant also forwards DecimalString to String directly.
This choice models the inlined scalar path for this particular writer.
Its control is the 1158-byte prices body at 0x2769830. In the upper
body the +644 and +743 fields reach 0x41c6610 directly, while the
two price lists both use 0x41a3fd0. All four direct helpers there
match outside relocations. The original attributes, crate partition
and applicability of this forwarding choice to other formats remain
unknown.

[comparison.json](comparison.json) records all caller blocks, control
bodies, field offsets, referents and hashes. [bodies.bin](bodies.bin)
holds five distinct Rust object bodies. There are 4559 raw-equal bytes
of 5012 and 4540/4540 outside 86 PLT32 calls and 32 PC32 literal
references. Each operand is four bytes with addend -4. Every literal
is checked, including cross-object DecimalString and the nested
SetGlobalOracleKindMap. Corrupting key bytes, either endpoint, the
first call opcode or the extent fails the corresponding check.

Of 86 calls, 66 reach sixteen helpers with matching full bodies outside
relocations. These include seven newtype writers, three nil writers,
the two borrowed headers, growth and reserve. All 21 comparisons
pass the CIE and CFI check without a padding difference. Both 999-byte
list helpers have 44 bytes of LSDA each. No helper credit is added.
The remaining 20 calls reach write_str at 0x25e8750 (1261 vs 1184
bytes) or 0x25e8bf0 (532 vs 650). The four payloads have no vtable
operands. Nested call and GOT destinations, the panic location at
offset 933 of each 999-byte helper, final linking and identity remain
open. No gate change. Next isolate the write_str buffer-growth paths.

## Reproduce

From the repository root on Linux x86-64 with git history, Python 3,
Rust 1.95.0 and the locked sources, use fresh directories.

```sh
p=research/work-items/RE-005-i3912-reference-prices-rmp
for n in c d; do
  bash "$p/build.sh" "work/five21$n"
  python3 "$p/check.py" --objects "work/five21$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records two builds under the scratch packet
name work/five21 using independent dependency caches from the
[priced template builds](../RE-005-i3912-priced-template/). Neither
the harness binary nor the captured node or visor was executed.
