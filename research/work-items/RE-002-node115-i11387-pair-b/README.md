# RE-002 · #11387 · Which primitive-types releases can supply the U256 reader?

Foundation / public dependencies, Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c4db87ea0eec8e557ab3191dcd55b63777366089`. Packet only. New work MIT.

**Conditional result** — Reduce the public candidates from 0.7.3, 0.12.1 and
0.12.2 to **0.12.1 or 0.12.2 with impl-serde 0.4.0**. The current
[table](../RE-002-i11387-crate-version-table/table.json) leaves the
primitive-types feature list empty. Its optional dependency can be tested
directly by following the compiler's U256 visitor through Serde. Earlier
[reader work](../RE-002-node115-primitive-content-readers/) established the
owned decoder. Here one build connects both string arms, the two byte
arms and the hex helper to that reader. All four FDEs were already registered.

## Evidence

Link-time ELF VAs, exclusive ends. The call at `0x20c612b` in the
`0x20c5820..0x20c68d4` FDE reaches the first row. [Raw records](records.json)
include both byte streams, object RELA tuples (offset, type, addend, symbol),
destinations in the same order, switch cells and path coordinates.

| Role inferred from compiler | VA range | Bytes | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|---:|
| U256 Deserialize | 0x285fb20..0x285fc1b | 251 | 235 | 235 | 4 |
| ContentDeserializer::deserialize_str | 0x1feed00..0x1feeef7 | 503 | 436 | 431 | 18 |
| deserialize_check_len visitor::visit_str | 0x26fa180..0x26fa2a0 | 288 | 248 | 248 | 10 |
| from_hex_raw | 0x2eabce0..0x2eabed0 | 496 | 472 | 472 | 6 |

The reader builds a 32-byte buffer with minimum zero, calls the decoder
at `0x285fb5e`, then rejects lengths above 32. Its failure LEA at
`0x285fc04` reaches `0x643def8`, primitive-types/src/lib.rs 97:2,
the feature-gated U256 macro. The decoder indexes `0x5db86c` by tag minus
12. All four signed cells reproduce from compiler PC32 addends.

* Tags 12 and 13 reach `0x1feed30` and `0x1feede1`. Calls at
  `0x1feed55` and `0x1feee02` reach the same visitor, including
  impl-serde/src/serialize.rs 265:45, 266:52 and 266:77. Its call at
  `0x26fa218` uses RELATIVE slot `0x64e0bd0` to the hex helper,
  which references 126:73 and 133:13.
* Tags 14 and 15 reach `0x1feed5f` and `0x1feeda4`. Both permit
  lengths in (0,32] for this visitor. Success calls memcpy via
  `0x64df508` at `0x1feee1b` and `0x1feee4c`, returns the length
  and stores tag 9. The mapping follows serde 1.0.229 private/de.rs
  1248–1265 and impl-serde serialize.rs 285–306. The upstream
  [changelog](../../../src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/CHANGELOG.md)
  records byte support as added in 0.4.0 (#668).

## Version inference and limitations

Under unpatched public sources, ordinary Cargo resolution and one release
per observed vendor directory, this establishes use of the optional
`impl-serde` dependency. The verifier recomputes both position digests
(5 and 23 descriptors, 2 and 12 positions). It takes the **unfiltered**
fits from [published.json](../RE-002-i11387-crate-version-table/published.json)
before applying any parent constraint. The child fits are 0.4.0 and 0.5.0.
The public sparse index requires ^0.3.1 for 0.7.3 and ^0.4.0 for both
0.12.x candidates. Only the latter intersect. Supplying 0.3.0–0.3.2 as
counterfactual children instead returns 0.7.3 with 0.3.1 or 0.3.2.

Only 0.12.2 and 0.4.0 were compiled. The other releases rely on the
existing published scoring and manifest evidence. No direct 0.7.3 build,
unique patch release, duplicate-source exclusion, feature closure or gate
credit. The integrated lock contains impl-serde 0.4.0 and lacks
primitive-types. Next test for 0.12.2-specific schema support or a
distinguishing uint dependency. A compatible uint 0.9.5 alone fits both.

## Implementation and comparison

[build.sh](build.sh) uses the existing risk-outcome-rmp lock, one job,
Rust 1.95.0, opt 3, overflow checks, ThinLTO and 16 CGUs. The local
jemalloc override skips the native build. The linker is disabled with
`-Clinker=true`. No probe or capture runs. The [probe](probe.rs)
requests real compiler specializations. Its bool reader keeps invalid_type
polymorphic. Without that reader the decoder measured 496 bytes with
jemalloc and 486 with the default allocator (470 at one CGU).
[Validation](validation.log) retains these pilot failures. H256 and U128
give 143 and 205 bytes against 251 for U256.

Raw equality is 1,391/1,538. The 38 actual four-byte PC32, PLT32 and
GOTPCREL fields include five equal bytes. All 1,386 fixed bytes agree.
Using the stated placements, signed LE32(destination − field VA − 4)
reproduces 1,538/1,538 with no further masks. The verifier checks the
internal call symbols, slot addends and seven Locations. Path comparison
uses vendor-relative suffixes and exact line/column. Other helper
placements are target-guided. External implementations, vtable contents,
unwind programs and whole-ELF identity remain open.

## Reproduce

Run offline from the checkout root. Python 3.14, binutils 2.47 and Rust
versions, input hashes and warnings are logged. Quick replay needs only
Python 3.11+ and the checkout. Full extraction also needs the cached
crates.io sparse indices for both crates, their two compiled archives
(MIT OR Apache-2.0) and an installed jemalloc shared library. It verifies
index snapshot hashes, archive SHA-256 and archived Rust sources against
the vendored files. VCS revisions and effective probe features are in
records.json. No registry writes. Repository-wide checks are coordinated
separately.

```sh
set -eu
p=research/work-items/RE-002-node115-i11387-pair-b
w=work/i11387-pair-b
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
mkdir -p "$w"
for i in a b; do
  bash "$p/build.sh" > "$w/$i.dir" 2> "$w/$i.log"
  python3 -B "$p/verify.py" "$(cat "$w/$i.dir")" > "$w/$i.json"
  cmp "$p/records.json" "$w/$i.json"
done
```

Both fresh extractions reproduced records.json. All 46 independent flips
at function boundaries and displacement starts failed placed equality.
