# RE-012 #3921 · Which pair layouts produce the three annotation arrays?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base feaa4e91e0. Static analysis of linked ELF VAs with exclusive
ends. Neither the captured node nor the probe was executed.

## Evidence

The [request table](../RE-001-i11361-w20-info-request-evidence/table.md)
supplies names. [census.py](census.py) follows signed offsets in the
selector table at 0x642598 referenced by 0x2f00c30. Each selected arm
advances the payload pointer by eight, calls its wrapper at arm +10 and
reaches the sequence writer via a direct call at wrapper +0x121.

| Slot | Request | Wrapper | Full FDE | Ring stride | Raw | Placed |
|---:|---|---|---|---:|---:|---:|
| 44 | perpCategories | 0x2ef9940 | 0x2eb5140..0x2eb5cf6 | 48 | 2906 | 2998 |
| 47 | tokenConciseAnnotations | 0x2eff060 | 0x2eb8340..0x2eb8dc5 | 80 | 2622 | 2693 |
| 45 | perpConciseAnnotations | 0x2efd200 | 0x2eb9be0..0x2eba792 | 96 | 2911 | 2994 |

These functions write arrays of pairs to an in-memory byte vector.
The empty-length branches at +0x7f, +0x7e and +0x7d respectively reach
an early closing bracket. The ring increments are at +0xb3, +0xb0
and +0xaf. The category writer escapes two strings. Both concise
writers reach 0x2f05440 for the value, then branch to the epilogue on
error. The token writer calls 0x2ee1ee0 twice with the vector and an
unsigned integer. Its decimal digit table at 0x642459 contains 00 to
99. The perp writer uses the same string escape as the category writer.
The tree and ring paths are included in each full comparison.

At 0x2f05440 the first field is category at offset zero. A niche test
at +0x6f skips displayName at offset 48 when absent. A zero length at
offset 40 skips keywords at offset 24. The corresponding literal
addresses are 0x459690, 0x64337f and 0x459368. This comparison concerns
the serialization layer only. It establishes no request availability,
persistent writes or network behavior.

## Implementation and comparison

[ser.rs](ser.rs) adapts the MIT hybrid iterator. The key models
Coin(String) and Token(usize) use derived serialization. These are
inferences about code generation on x86-64. The plain-key control
substitutes String and u64 at unchanged strides and produces 3114,
2760 and 3008 bytes respectively. A probe with Token(u64) and a
different sibling slice user also reached 2693 bytes but reversed the
two integer call arguments. Four non-relocation bytes differed. The
auxiliary display, scalar and slice users influence inlining. Their
own bodies receive no credit.

The three serde_core 1.0.229 collect_seq specializations using
serde_json 1.0.154 are shared dependencies. They total **8439/8685
raw and 8685/8685 placed**. [bodies.bin](bodies.bin) contains the
complete unplaced symbol bytes in table order. [census.json](census.json)
preserves the comparisons, adjacent helper evidence, negative builds,
relocations, FDEs, CFI and LSDA sites. The comparator follows compiled
adapter edges. It checks symbol names, zero placeholders, types and
addends before placing 28, 21 and 25 four-byte fields. PLT32 calls,
PC32 references and GOTPCREL slots use destination minus four minus
field VA. Destinations are target informed. Only the uniqueness scan
masks the fields. Each writer matches one of 3, 1 and 13 single-start
FDEs of its size respectively. Changing the first opcode or shifting any
one edge by a byte fails. All three CFI and LSDA site records agree.

Seven helper placements get no additional credit. They cover the integer
and brief writers, the category and displayName field writers, escape,
reserve and grow. Only reserve has four extra trailing zero CFI bytes.
The checked data includes both escape tables, digits, field names,
btree panic locations and dynamic slots. Vendor source paths differ
at 0x6461390 and 0x6460c08. The record preserves their different length
fields and checks line and column only. The keywords field serializer
is 906 vs 407 bytes. Its target calls 0x2eca910 at 0x2ec2ff1. Next
test the slice serializer there. Wrapper bodies, linked unwind pointers,
external calls, original types and the component denominator remain open.
No first-party credit or acceptance gate change.

## Reproduce

Use fresh directories from the repository root with cached locked
dependencies. [build.sh](build.sh) uses rustc 1.95.0, opt-level 3,
overflow checks, 16 rlib codegen units and four for the ThinLTO static
library. [offline.log](offline.log) records the two object manifest
hashes, versions and both replays. The allocator emitted two cfg warnings.

```sh
set -eu
p=research/work-items/RE-012-info-annotation-arrays-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i33G work/i33H; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c arrays.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33G/arrays.sha256 work/i33H/arrays.sha256
```
