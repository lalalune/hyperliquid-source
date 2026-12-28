# RE-001 #3906 and RE-002 #11364 · MessagePack map visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of the four remaining MessagePack map readers in the
[provisional inventory](../RE-001-node115-foundation-binary-inventory/).
No captured executable or reader ran. This change has no UI.

## Which readers match?

The four 2,073-byte callers issue a direct call at offset +0x135.
The target addresses, FDE lengths and call destinations below are observations.
The row type names come from the compiler probe and remain hypotheses.

| Caller | Visitor | Bytes | Key and value candidates | Value call | Growth via GOT | Constructor | Unequal bytes after placement |
|---|---|---:|---|---|---|---|---:|
| 0x4bffc10 | 0x596c600 | 1,269 | User, VaultUserState | 0x4973dc0 | 0x43bc2f0 | 0x4dbdc20 | 4 |
| 0x4b250d0 | 0x5970900 | 1,268 | CValidator, PublisherVisorVersionReport | 0x4b6a360 | 0x43bd400 | 0x4daef10 | 0 |
| 0x4ab9ef0 | 0x5973d20 | 1,349 | User, EvmUserState | 0x4ba2ce0 | 0x43bbe90 | 0x4dbcd40 | 0 |
| 0x4bf76c0 | 0x59835f0 | 1,369 | CValidator, CValidatorState | 0x48acec0 | 0x43bcb40 | 0x4db38c0 | 0 |

The [reader](read.rs) requests bounded initial capacity using the
[existing hinted map](../RE-001-node115-foundation-rows-hinted-second-copy/harness/),
appends each decoded pair, then passes the resulting vector to
`from_unique_rows`. Failure produces the diagnostic `duplicate key`.
Both builds reuse the [earlier value models](../RE-001-i3906-foundation-rmp-key-flow/rowlib.rs).

The direct loop reproduces the [earlier mismatches](../RE-001-i3906-foundation-rmp-key-flow/)
of 21 and 19 bytes. It also produces a 1,278-byte vault visitor and a
1,369-byte validator state visitor with 475 unequal bytes outside relocation
fields and a different LSDA. The staged loop passes the optional row through
two identity transformations before insertion. These are compiler experiments
that preserve both the end marker and the payload. They establish one way to
reproduce the code, without identifying the original Rust syntax.

## What remains different?

In the vault reader the key result begins at rsp+0x49. Instructions at +0x1d8
and +0x1c6 store key bytes 4 and 6 in slots 0x16 and 0x15 in the object.
The target uses 0x15 and 0x16. The reloads at +0xc7 and +0xd9 use the
corresponding slots and write to the same row offsets on both sides.
The [tests](../../../tests/test_foundation_map_visitors_115.py) check the
source loads, spills, reloads and row stores. The four displacement bytes
remain unequal. No slot or register normalization is used.

[Records](records.json) preserve both sets of compiler bytes, relocation
entries, linked symbol names, literals and unwind fields.
[Replay](replay.py) checks five GOTPCREL, five PLT32 and two PC32 fields per
staged visitor, each with addend −4. It writes only these four-byte ELF fields
using the destinations observed in #115. It checks the allocator and growth
slots, both literal contents and the resume import. The key call at 0x479cce0
uses `User` at 0x45a0ec or `CValidator` at 0x92548a. The error string is
at 0x9385ec. The comparisons do not establish helper-body identity or whole-ELF
placement.

All four staged frames agree under the existing
[unwind comparison](../../../tools/unwind_compare_115.py), including the CFA
programs and LSDAs, with no padding change. The [ledger](results.tsv) and
[placed bytes](placed.bin) include only the three exact bodies in ascending
address order. [Differences](differences.json) records the staged byte triples
(offset, compiler, target), the direct loop's unequal offsets outside relocation
fields for equal-length symbols and the direct frame differences. The null
offset list marks a length mismatch. No broader gate advances here.

## Replay

From the repository root with the pinned target and Rust 1.95.0 installed,
run the following commands. The build uses the vendored workspace offline.
The [offline log](offline.log) records the fresh comparison and controls.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-map-visitors
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_map_visitors_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
