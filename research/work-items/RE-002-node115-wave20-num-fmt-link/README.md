# RE-002 · Rust integer formatting in Wave 20

The [replay](rebuild.py) reconstructs 137 complete rust-core .text FDEs
in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [linked bytes](linked-code.bin) agree at all 50,066 positions.
No mask or candidate search is used. The [record list](linked-comparison.json)
retains the original identifiers in
`89c90ff4a905403e50b34e2b739516c263c65c4d`.

| Prior census | Functions | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| Unattributed A | 84 | 29,208 | 31,199 |
| Unattributed B | 53 | 17,743 | 18,867 |
| Total | 137 | 46,951 | 50,066 |

## Resolving repeated digit tables

The key evidence is two distinct Rust sysroot functions outside the
measured cohort. The u32 and usize Debug functions reference all four
data objects. Their rlib hashes, complete compiler sections and relocation
records are checked against the [sysroot census](../RE-002-node115-std-census/).
Their separate target FDEs have verified extent, digest and comparison
outside the recorded relocation fields. The replay resolves the four
PC32 references from each witness and requires both to identify exactly
the same four addresses. It then checks each complete compiler payload
at that address in .rodata. Neither witness receives new byte credit.

| Compiler literal | Bytes | Exact copies in .rodata | Witness VA |
| --- | ---: | ---: | --- |
| Decimal pairs 00 through 99 | 200 | 34 | 0x46ea12 |
| Lowercase hexadecimal digits | 16 | 4 | 0x455d40 |
| Uppercase hexadecimal digits | 16 | 3 | 0x450b60 |
| Hexadecimal prefix | 2 | 113 | 0x4790cd |

The [Wave 20 B release harness](../RE-001-node115-wave20-unattributed-b-census/harness/)
provides rustc 1.95.0 ThinLTO objects for the callers. Each anonymous
data reference must resolve to an external compiler definition containing
one of these entire payloads. The separately attributed pad_integral
and signed integer Display helpers supply unique RELATIVE GOT slots.
For every caller the signed displacement is the binding minus four
minus the field address. This reconstructs 533 PC32 and 263 GOTPCREL
operands from zeroed compiler fields. No measured caller supplies its
own placement. Replacing its first literal with another witnessed
literal invalidates all 137 predictions, changing 486 positions.

Every selected compiler section has the original bytes and relocation
geometry. 108 match the original compiler symbol and 29 A callers use
equivalent generic layouts under another symbol. Multiple compiler
aliases must agree on their references. The original application types
are unknown. The replay excludes previous [drop](../RE-002-node115-wave20-alloc-drop-link/)
and [panic](../RE-002-node115-wave20-alloc-panic-link/) IDs. Of 205
remaining rust-core records with PC32 operands in A and B, 68 lack
these source or address witnesses. They remain deferred along with
the full-ELF and dependency identity questions.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-num-fmt-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_thinlto_std_vendor_census_115 tests.test_collections_monomorph_census_115 -v
```

Two release object trees replayed identically with `--deps` pointing to
x86_64-unknown-linux-gnu/release/deps. The clean build used the original
locked harness. No captured program was executed. The Rust instructions
retain the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
