# RE-001: 3,756 node #115 functions name the type they decode

- Components: none assigned. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the strings and counts; inference for what the functions are. No gate, owner or
  window changes.

## Question

About 56,000 functions have no match, and earlier censuses divide them by panic `Location`, callers or neighbours.
A [check of the neighbour rule](../RE-001-node115-neighbour-attribution-test/README.md) found none of these reliable
near first-party code. Do the functions carry evidence of their own?

## Result

Yes, for the decoders that `serde`'s derive generates. When a sequence is too short, the derived code reports a
constant such as `struct UserState with 4 elements`. The function loads the address of a relocated
`{text, length}` pair in `.data.rel.ro`, so the text and its length are exact. For example, `lea rdx` at `0x17fdda2`
in the function at `0x17fdd80` loads `0x641cf60`, which holds a pointer to `0x457600` and the length 32.

| Functions with such a string | Functions | Bytes |
| --- | ---: | ---: |
| All | 3,756 | 15,394,000 |
| Names specific to this program (327 types) | 3,550 | 14,538,911 |
| Names a public crate may also use (26 types) | 206 | 855,089 |
| Reference library Locations only | 3,588 | 15,250,108 |
| Reference no Location | 168 | 143,892 |

- Every function names exactly one type, although some name several variants of it. [functions.tsv](functions.tsv)
  gives the address, extent and strings, which also state the number of fields.
- None references a first-party `Location`. That is why the Location censuses do not see them: the derive adds no
  panic site, and the inlined `rmp-serde` and `serde_json` code brings its own.
- These functions cover 18% of `.text`. At this registry snapshot 3,604 of them, 15,324,389 bytes, are unmatched.

## What it corrects

- The [denominator census](../RE-001-node115-component-denominators/README.md) counts functions that reference only
  library Locations as "known dependency / vendored / sysroot" (61,168,587 bytes), unless they were already
  registered as first-party. About 15.2 MB of that is these decoders. Their source is a derive on a named type, and
  327 of the 353 names are not ones public crates are known to use, so most of it is first-party scope.
- 110 of the functions (32,820 bytes) are registered as `vendored-crates` windows, including decoders of
  `EvmEscrowLimits` and `CloidTracker`. The byte comparisons are unaffected. Whether a derived decoder should count
  as first-party is a registry policy question for the maintainer; the windows are not changed here.

## What it does not settle

- **The component.** A type's name does not say which component owns it, or even which type it is: eight functions
  decode a `UserState` with 4 fields and eight another with 2. I compared names with the struct and enum
  definitions in `src/`. Of the 42 functions registered as first-party, 15 name a type defined under one component
  only, and the reviewed component agreed in 9 of them.
- **The whole function.** The string proves that the decoder of that type is present, including when it was inlined
  into a larger function. Most of the bytes may be inlined library code.
- **The complete set.** Only derived sequence decoders with at least one field are found. Map-only decoders,
  serializers, `Debug` bodies and hand-written implementations are not.
- **The 26 general names.** `GENERIC` in [decoders.py](decoders.py) lists them. The list is a judgement.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-decoder-type-names/decoders.py
python3 -m unittest tests.test_decoder_type_names_115
```

Needs Capstone 5.0.7. The target-derived counts must match exactly. `registry_snapshot` in
[records.json](records.json) is recorded but not rechecked, because the registry grows. Four negative controls cover
a dropped function, a changed type name, a changed extent and an edited table. Output is in [offline.log](offline.log).

## Next

Group the functions by type. Many types are decoded repeatedly, for different formats and callers: `UniqueKeyState` and
`RawSignatureTracker` in 80 functions each, and variants of `VoteGlobalAction` in 442. One reconstructed type definition with the right field count can be tested against many unmatched functions at once.
