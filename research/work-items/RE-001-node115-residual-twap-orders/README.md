# RE-001 #3929 • Middle TWAP order MessagePack writers

Orderbook. Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e0247d89ff. Which writers call the middle TwapSpec fields from
the [existing MIT orderbook harness](../RE-006-node115-orderbook-twap-writers/README.md)?

## Reproduce

From the checkout root, using a fresh directory exactly two levels below it.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0 (59807616e),
Cargo offline and locked, release opt-level 3, overflow checks, ThinLTO,
16 codegen units, save-temps, bin named, metadata orderbook. Only compiler
outputs and target bytes are read. Neither executable runs.

```sh
p=research/work-items/RE-001-node115-residual-twap-orders
bash "$p/build.sh" work/i11fresh
python3 "$p/check.py" work/i11fresh
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add `--register` to the Python command to replay the orderbook shard update,
then run `make catalogue`. Source hashes, raw differences, helper comparisons,
call bytes, CFI and every operand are in comparison.json. bodies.bin holds
one unlinked section per writer from separate Perp and Spot order builds.

## Observations

All four empty-attribution S3 rows have complete .eh_frame extents in the
authenticated ELF. VAs are half-open, .text file offset is VA minus 0x1000.
The code checks the indicated direct calls within their caller FDEs.

| Writer VA range | Call site | Address call target | Spec field | Raw equal | Outside RELA |
| --- | --- | --- | --- | --- | --- |
| 0x38c8f90–0x38c933f | 0x41ba1c8 | 0x41a0bd0 | 0x3918d40 | 880/943 | 863/863 |
| 0x38c9340–0x38c96a1 | 0x4185318 | 0x419f260 | 0x39195a0 | 794/865 | 777/777 |
| 0x38c96b0–0x38c9a5f | 0x41bba48 | 0x41a0bd0 | 0x391af50 | 880/943 | 863/863 |
| 0x38c9a60–0x38c9dc1 | 0x4129428 | 0x419f260 | 0x391a840 | 793/865 | 777/777 |

The 943-byte bodies write u and t inline. The 865-byte bodies reference
u at 0x7a03fe and t at 0x7a0400. All four pass seven bytes at 0x7c80a4
(Address) with the user at +0x40. The trigger at +0 writes a conditionally
(0x7a045e) and p, followed by the spec at +0x10 and T (0x7a151b) from
+0x38. The spec helpers match the earlier s-field comparison. For each pair
their only differing call destination is this spec helper. Both helper
bodies match the corresponding compiled serialize_field outside RELAs,
with identical resolved destinations across the pair, including data.
No extra credit for helpers, aliases or padding.

## Inference, controls and gaps

The existing TwapOrder<M> derives reproduce this layout for owned (943)
and borrowed (865) Vec writers. Market identity within either pair is
unresolved. In the ordinary harness release build the address conversion
inlined (661/800 bytes). The probe replaces Address in a temporary harness
copy with an out-of-line generic newtype call on the same H160. A second
Account root accepts a variable name to retain the serializer's name
arguments. With two fixed seven-byte names the orderbook metadata build
gave 931/853 instead. Account and the inlining boundary are probe choices,
not recovered source. No dependency edits.

Two fresh builds per market yield the same 1,808 source bytes per market,
symbols, references and comparisons. The input selects just one TwapOrder
market root at a time to avoid compiler aliases between market types. Four disjoint targets total 3,616 bytes, 3,347 raw equal,
3,280/3,280 outside 84 four-byte PC32/PLT32 fields (addend −4), zero raw
bodies. The verifier checks the targets of all fields and literal contents,
rejects truncation, swapping twin call bindings and a bit flip at every
byte, and compares FDE lengths and CFI excluding the CIE pointer and start
displacement. No LSDA on these writers.

Both write_address adapters are 219 bytes but only 93/195 non-relocation
bytes agree in each. The target compares the extension name with immediates
and the adapter uses RIP-relative loads. A separate rmp-serde
serialize_newtype_struct instance in the same build, selected by the
20-byte hex input and write_str binding, **does** qualify for each target
(203/203 unmasked). The calls use slot 0x64e4d08, RELATIVE to 0x2eabb50,
and write_str at 0x41c6610 or 0x41c6110. Both reference "expected tuple"
at 0x7c1925. These are alternative helper controls, not the actual adapter
symbols referenced by the compiled order. Neither receives window credit.
Next reproduce the order calling those rmp-serde symbols directly.
Caller bodies, remaining helper implementations, global data, CIE placement,
exact original flags and whole-ELF identity are open. No gate change.
