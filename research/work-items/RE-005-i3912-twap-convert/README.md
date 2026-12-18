# RE-005 #3912 · TWAP JSON and MessagePack size conversion

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Source base c6aea93ba7.
Two complete wrapper comparisons. No execution of the node or probe.

## Evidence

The two direct calls at 0x20157f5 and 0x2015983 in the 3653-byte FDE
0x2015360..0x20161a5 reach 0x292b300..0x292b469. The JSON wrapper
copies 24 bytes from rsp+8 to rsp+0x30 before the decimal call at
0x292b387. The conversion result starts at rsp+0x50. The word 418
selects success. On either error, byte 22 in the output is set to 2.
On success the size is at +0, minutes at +8, asset at +16 and flags
at +20 through +22. These offsets describe this Result representation.

[value.rs](value.rs) moves the decoded string by value. The earlier
[TWAP attempt](../RE-005-i3912-twap-content/README.md) had a 354-byte
JSON function with LTO off. In this probe disabling LLVM SimplifyCFG
common-instruction sinking keeps the result stores separate and
gives the 361-byte match. Restoring the compiler default gives 354
bytes with the same source. This identifies a sufficient build setting.
The original build flags remain unknown.

How does the 340-byte wrapper at 0x3c4b690..0x3c4b7e4 differ from
the 366-byte copy at 0x292b470? The caller FDE at 0x3a2e0c0..0x3a2f201
contains two direct calls at 0x3a2e615 and 0x3a2e77b. Both read
the byte at rsp+0x20 from the result and branch on inequality to 9.
The wrapper writes 9 to the first output byte at 0x3c4b736.

At 0x3c4b6b2 the wrapper passes rsp+8 as the temporary result slot.
On error it copies two 16-byte chunks into the caller's result. On
success the loads at 0x3c4b6e3..0x3c4b6fe read a qword at rsp+0x20,
a dword at rsp+0x28 and bytes at rsp+0x2c through +0x2e. At 0x3c4b703
it passes rsp+8 directly to the converter. There is no intermediate
24-byte String move. The returned word at rsp+0x30 is compared to
418. Equality selects the success payload, with the converted value
at output +8, minutes at +16, asset at +24 and flags at +28..30.
The field names, serde Content buffer and MessagePack error type are
inferences from the Rust comparison and [TWAP field dispatch](../RE-005-i3912-twap-fields/README.md).
The asset newtype and default false values for reduceOnly and randomize
follow the matched [RE-008 wire model](../RE-008-fam-a-order-decoders/wires/src/types.rs).
Omitting both defaults leaves the same wrapper body but changes our
compiled visitor from 6699 to 6754 bytes. The separate RE-008 build
matches the full 7095-byte visitor outside relocations.

## Implementation and comparison

[twap.rs](twap.rs) uses a single owned string. ManuallyDrop holds the
decoded result in place. The error path recovers the result, and
[decimal.rs](decimal.rs) takes the string before attempting conversion.
The remaining fields need no drop. This models the observed slot reuse.
The original Rust ownership syntax and exact converter ABI remain unknown.
The error enum models the size, alignment and success niche only.

Two complete STT_FUNC symbols and two FDEs, zero raw matches and two
relocation-qualified matches. JSON agrees on 342/361 raw bytes and
341/341 fixed bytes. MessagePack agrees on 320/340 raw bytes and
320/320 fixed bytes. [comparison.json](comparison.json) records
all hashes and differing offsets, 16 matching decoded CFI rows per
function and ten four-byte relocations with addend -4. Only these
fields are masked.

JSON operands

| Offset | Type | Destination | Check |
| ---: | --- | --- | --- |
| 23 | PC32 | 0x5ffe06 | TwapWireSerde literal |
| 30 | PC32 | 0x6440a88 | Same 12 names and lengths as below |
| 51 | PLT32 | 0x20b9ac0 | deserialize_struct, 5416 target vs 6087 compiled |
| 137 | GOTPCREL | 0x64e4d00 | RELATIVE to 0x3be4ba0 |
| 346 | PLT32 | 0x2e325b0 | custom, 228 target vs 258 compiled |

MessagePack operands

| Offset | Type | Destination | Check |
| ---: | --- | --- | --- |
| 23 | PC32 | 0x7bc409 | TwapWireSerde literal |
| 30 | PC32 | 0x6476a60 | 12 lengths and pointers to a, asset, b, isBuy, s, sz, r, reduceOnly, m, minutes, randomize, t |
| 51 | PLT32 | 0x3a39b90 | deserialize_struct, 7095 target vs 6699 compiled |
| 122 | GOTPCREL | 0x64e4d00 | RELATIVE to 0x3be4ba0, [decimal evidence](../RE-004-node115-decimal96-normalize/README.md) |
| 331 | PLT32 | 0x30461f0 | custom, 218 target vs 248 compiled |

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and GNU readelf 2.42. The locked offline RE-010 reader
harness supplies the dependencies. [build.sh](build.sh) uses opt-level
3, overflow checks, 16 codegen units and LTO off. Only the JSON
by-value probe uses `-Cllvm-args=-simplifycfg-sink-common=false`.
The object reader
omits compiler symbol hash suffixes. Use fresh output directories.

```sh
p=research/work-items/RE-005-i3912-twap-convert
for n in a b; do
  bash "$p/build.sh" "work/ip10pair$n"
  python3 "$p/check.py" --objects "work/ip10pair$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Both clean builds](offline.log) reproduce the comparison. Reading
the scalar fields in declaration order instead of memory order gives
the same 340-byte extent but 25 fixed differences at +83 through +164.
For each wrapper six single-bit corruptions including both boundaries
fail, as does a swap of the last two aliases. The in-place JSON probe
is 328 bytes against 332 at 0x3c4b540. Its MessagePack counterpart
is too short for 0x292b470. The by-value build emits the 366-byte
0x292b470 wrapper already covered by the prior packet. Neither sibling
earns credit here. The called bodies, their data and vtables,
exception metadata beyond decoded CFI and final linked layout remain
open. No gate change. Next isolate the shared JSON error and success
stores at 0x3c4b5da.
