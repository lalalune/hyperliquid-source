# RE-005 #3912 · TWAP conversion after buffered MessagePack decode

Component `action-wire`. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, ends exclusive. Source baseline e1e6e48728.
Static analysis and independent Rust object builds only.

## Evidence

Which error type and output layout fit the TWAP wrapper that calls the
[decimal converter](../RE-004-node115-decimal96-normalize/README.md)?
Calls at 0x20ef4b5 and 0x20ef61b in the 4417-byte FDE at 0x20eef60
reach 0x292b470..0x292b5de. At +20 and +27 it takes the address of
`TwapWireSerde` and an array of 12 names. The struct call at +50
consumes these arguments. The first error branch copies two 16-byte
chunks to the result. On success the second call at +140 takes the
string previously at the start of the temporary. At +151 it compares
the zero-extended word returned at rsp+0x50 with 418. Equality reaches
the stores to the result payload. Otherwise a call at +356 constructs
the decoding error from the conversion error.

The [candidate](twap.rs) matches with serde's ContentDeserializer
and rmp_serde::decode::Error. Its successful Result carries the scaled
quantity at +8, minutes at +16, asset at +24 and the three flags at
+28 through +30. These are offsets in this result, not in an isolated
Twap. Field meanings are inferred from the [wire model](../../../src/node115-alt-trading-action-deserialize/src/types.rs).
The two extra wire-only readers share deserializer code across modules.
The decimal model wraps the existing RE-010 scaled function. Its error
enum models only size, alignment and the success niche. Variant names,
payload meanings and formatting are unknown.

## Implementation and comparison

One entire STT_FUNC against one entire FDE. Zero raw matches, one
relocation-qualified match, 346/366 raw bytes and 346/346 fixed bytes.
The [record](comparison.json) retains all difference offsets, object
relocations, source and target hashes and all 16 decoded CFI rows.
Only four-byte fields with addend -4 are excluded.

| Offset | Relocation | Target | Check |
| ---: | --- | --- | --- |
| 23 | PC32 | 0x5ffe06 | 13 literal bytes |
| 30 | PC32 | 0x6440a88 | 12 lengths and RELATIVE pointers to a, asset, b, isBuy, s, sz, r, reduceOnly, m, minutes, randomize, t |
| 51 | PLT32 | 0x2037380 | deserialize_struct, 7095 target vs 6211 compiled |
| 142 | GOTPCREL | 0x64e4d00 | RELATIVE to 0x3be4ba0, converter body uncredited |
| 357 | PLT32 | 0x18bdbb0 | custom, 218 target vs 248 compiled |

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, GNU
binutils 2.42 and rustc 1.95.0. Use fresh output directories.
[build.sh](build.sh) uses locked offline RE-010 readers and emits
relocatable objects at opt-level 3, 16 codegen units, overflow checks
on and LTO off. Compiler hash suffixes are removed from symbol labels.

```sh
p=research/work-items/RE-005-i3912-twap-content
for n in a b; do
  bash "$p/build.sh" "work/tclean$n"
  python3 "$p/check.py" --objects "work/tclean$n"
done
objdump -d -Mintel --start-address=0x292b470 --stop-address=0x292b5de artifacts/node/115/hl-node
python3 "$p/check.py" --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Results and limitations

[Both clean builds](offline.log) reproduce the same body, operands and
CFI. Single-bit changes at offsets 0, 50, 140, 152, 356 and 365 fail,
as does exchanging the last two aliases. The JSON candidate is 354
bytes against 361 at 0x292b300 and 332 at 0x3c4b540. The second
MessagePack wrapper 0x3c4b690 is 340 bytes.

Changing only the TWAP object's compiler setting to `-Clto=thin`
produces the correct lengths for both 0x292b300 and 0x292b470.
Both fail outside their five relocation fields. In the error path,
the object loads the 16 bytes at rsp+0x58 into xmm0 early and
copies five aligned blocks with xmm1. The target copies the aligned
blocks with xmm0 before loading rsp+0x58. This accounts for 82
differing fixed bytes in each function, at offsets 226 through 312
in JSON and 234 through 320 in MessagePack. The control compares
whole object functions before linking. Both builds reproduce the
same offsets and hashes.

No credit for these
controls or for either called helper. The precise error type, converter
semantics, linked layout, exception metadata beyond decoded rows and
component-wide identity remain open. No gate change. Next check which inlining decisions preserve both
the JSON error exits and the target copy order.
