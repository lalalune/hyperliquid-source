# RE-015 • Issue #3909 • Integrated AwsName display and string parsing

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1dec37ecd. Only the Rust unit tests execute. The node and the
release probe are inspected statically.

## Finding and fix

0x1774e60 dispatches on the name byte. Each of the 79 arms supplies
a spelling and length and tail-calls through 0x64df720 to 0x167fa70.
The [external slot census](../../RE-002-node115-thinlto-external-slots-link/)
binds this to core::fmt::Formatter::pad. The previous Display used
write_str and ignored width, fill and precision. The new width test
failed on the previous implementation with `Ec` for `{name:*>16}`
instead of `**************Ec`. The tests now exercise all 79 names
with fill, alignment, truncation and zero precision.

The discriminant list generates the spelling, display and parse arms.
The compiler generates the length gate in FromStr. The former explicit
range check produced a 2,248-byte function with the table reference
at +0x19. The integrated function now emits 2,246 bytes with that
reference at +0x13.

## Placement

The probe retains the two real trait methods and a compile-time
descriptor array built from ALL and as_str. Resolve all 79 absolute
object relocations, including offsets into merged literal sections.
Both target arrays at 0x63f8788 and 0x6410ce8 agree in all 1,264
storage bytes and all 79 resolved spellings each. Only 15 strings
share addresses across the arrays. The [parent scan](../xrefs.json)
puts the second array in the local visitor's path at 0x1774947.

Use that array's first string as the anchor. Immediately before it
are 12 signed length-dispatch entries and, preceding those, 79 signed
display entries. Check the full 364 bytes against the compiler's PC32
relocations to the corresponding function. Require each display arm's
literal to agree with its compiler jump index. Bind the literal by
spelling in the second array and the pad symbol by the external census.
Then apply S + A − P to the [compiler code](source.bin) with no masks.
The code comparison uses no displacements from the captured functions.

| FDE start | Equal before | Fields | Equal after | Jump table |
| --- | ---: | ---: | ---: | --- |
| 0x1774e60 | 1,045 | 159 | 1,681/1,681 | 0x481bd0 |
| 0x1775500 | 2,242 | 1 | 2,246/2,246 | 0x481d0c |

Both CIEs and linked FDEs agree. [Records](records.json) retain
each destination, jump offset and descriptor pointer. Shifting any
one code destination, flipping any jump offset, swapping equal-length
names or substituting the first array fails. These are integrated
reproductions of already registered windows. No incremental byte
credit, inference about other consumers or component gate change.

## Offline replay

Use Python 3.12 with Capstone 5.0.7 and the locked local Cargo cache.
The probe specifies edition 2021, rustc 1.95.0 (59807616e), ThinLTO,
opt-level 3, checked overflow and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-015-node115-constants-lazy-selectors/names
CARGO_BUILD_JOBS=8 python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_constants_name_tables_115
cargo +1.95.0 test --offline --locked --manifest-path src/global-constants/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
