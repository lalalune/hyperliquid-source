# RE-002 #11387 · Which arrayvec builds reproduce the decimal digit worker?

Foundation, public dependency evidence, base 3a2ab957b183a2955a8848616ff36a956d078d9c.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

**0.7.8 reproduces the complete retained 0.7.6 object body and relocation
geometry.** This supplies a second positive candidate for the registered
0.7.6 window. The [table's witness 33](../RE-002-i11387-crate-version-table/README.md)
groups five versions. The [earlier build](../RE-002-i11389-p20-decimal-display/README.md)
left 0.7.4 open and measured a 0.7.9 failure. The new controlled builds
distinguish both from 0.7.8 in this consumer.

| arrayvec | rust_decimal 1 CGU | 16 CGUs |
|---|---:|---:|
| 0.7.4 | 1265 | 1377 |
| 0.7.8 | 1379 | **1541** |
| 0.7.9 | 1516 | 1558 |

One target FDE, six fresh candidate comparisons, zero raw matches, one
relocation-qualified match and five unequal extents left unaligned. The 0.7.6
baseline is a retained comparison. Its harness used ThinLTO. No new coverage.

## Evidence

ELF VAs, exclusive end. FDE 0xfdde30 uses CIE 0xca6ed8 (zR, PC-relative
signed 4-byte encoding), covering 0x5c43040..0x5c43645. The direct call at
0x5c449ef lands at the start. Source identity follows the registered
`node115-i11389-p20-decimal-display-5c43040` and fresh ELF symbol
`rust_decimal::str::to_str_internal`. At 0x5c435e4 the RIP-relative LEA
references 0x64c13c8 (234:33), the array_string.rs subtraction identified by
[the operation check](../RE-002-i11387-pair23-A-release-constraints/README.md).
This also explains why token presence alone is insufficient for 0.7.4.

[offline.log](offline.log) records lengths, SHA-256 and all masked operands
(offset, ELF type, addend, source and target bytes). 1475/1541 bytes equal
raw, 1461/1461 outside sixteen PC32 and four GOTPCREL fields of four bytes
each, addend -4. The 0.7.8 body also equals 0.7.6 before masking. A bit flip
in the instruction prefix at +955 fails, as does one-byte truncation.
[original.log](original.log) preserves lines 21–25, 38–42 and 46–48 of
[the prior log](../RE-002-i11389-p20-decimal-display/offline.log)
(SHA-256 6fd8aa33484f0b292470d2b5076fca0da1f8d22414d7270df221b5d1b14b1a62),
including its default-feature control.

## Offline replay

From repository root on macOS arm64, Python 3.12.14, pyelftools 0.33,
installed rustup 1.95.0 toolchain with Linux x86-64 std. Set CACHE to a
directory of the five public .crate archives named in replay.py. Checksums
come from the table's published.json and prior harness/Cargo.lock.
arrayvec and num-traits are MIT OR Apache-2.0, rust_decimal MIT.
Only checksummed Rust sources are extracted into temporary storage.
No Cargo, build scripts, linking of executables or execution of output.
The driver supplies empty README-lib.md for doc inclusion and has_total_cmp
for num-traits 0.2.19 with i128. No default features. rustc uses opt-level 3,
checked overflow, rlib inputs and object output. Only the decimal crate's
CGU count varies within each pair.

```sh
D=research/work-items/RE-002-i11387-115-remaining-11387
(cd "$D" && shasum -a 256 -c MANIFEST.sha256)
python3 "$D/replay.py" . "$CACHE" | diff -u "$D/offline.log" -
```

## Limits

The exact release remains unresolved. 0.7.6 and 0.7.8 fit, 0.7.7 was
unavailable offline. Test 0.7.7 next under these same settings. Other
profiles can change extents even for the positive source. Helper, vtable,
linked data, final relocation destinations, full feature graph and whole
ELF identity remain outside this comparison. No lock or gate change.
