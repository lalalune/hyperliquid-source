# RE-002 · #3929 · Outcome and question JSON entries

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which same-size `SerializeMap::serialize_entry` bodies encode the two
vectors in outcome metadata? [typed.rs](typed.rs) projects the
[RE-012 record writers](../RE-012-i3921-info-api-outcome-meta-115/)
onto Serde 1.0.229 and serde_json 1.0.154. All Rust names describe
inferred roles. The previously compared [HSE2](../RE-002-i3929-harness-same-extent-wave2/)
candidates remain available in full as prior candidates.

| HSE2 | Full FDE VA | Key | Row VA | Stride | Prior raw | New raw | Equal outside RELA |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: |
| 477 | 0x2ec3740..0x2ec39c8 | questions | 0x2f164a0 | 112 | 600/648 | 607/648 | 596/596 |
| 479 | 0x2ec5b60..0x2ec5dee | outcomes | 0x2f16b80 | 160 | 590/654 | 613/654 | 602/602 |

[bodies.bin](bodies.bin) contains just these two unchanged compiler
sections. They add 30 equal raw bytes. All 26 four-byte compiler
relocations remain zero and unresolved. Neither body is raw exact.
No helper, caller, record, component or full-build credit.

## Identity and controls

* At 0x2f16a00 the caller loads `outcomes` and `questions` and reaches the
  entries at operand offsets 110 and 156. In both entries, offsets 221
  and 295 call the first and subsequent record writers. These agree with
  the same-build compiler symbol for the respective vector element type.
  Each entry has one literal match across all complete FDEs of its size
  (69 or 44). No sibling body is reused.
* The full caller and outcome writer match the earlier RE-012 compiler
  bytes and every one of their native referents. The 408-byte question
  writer also matches the historical [Wave 4](../RE-001-node115-first-party-serialize-wave4-census/)
  comparison. Its six keys include `namedOutcomes` supplied through the
  55-byte field adapter at 0x2f19950. [The report](comparison.json)
  retains 48 direct transfers, 22 keys and literals, two panic locations
  at serde_json/src/ser.rs line 641 column 42, historical failures and
  all competing same-size scores.
* The original RE-012 model compiled in this harness yields entries of
  514 and 536 bytes and a 427-byte question writer. The new probe uses
  `collect_str` for the fee, transparent numeric identifiers and sets
  for the two named outcome fields. A separate `questionx` build yields
  identical caller and entry bytes but fails the key comparison.
  The verifier also flips each literal byte, omits each relocation in
  turn, perturbs each native operand and shifts both boundaries.
* The two set paths at 0x2f19950+21 and 0x2f164a0+278 converge on
  0x2ec5f70. Its descent at 0x2ec6080 reads a child at +104, and the
  parent index and length at 0x2ec60f3 and 0x2ec6100 use +96 and +98.
  The two projected BTreeSet specializations have distinct symbols and
  the same unlinked instructions. This supports tree storage. The
  exact Rust types of the identifiers remain open.

## Limits of the nested writers

The issued [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/harness/)
lock contains itoa 1.0.19. [itoa11.lock](itoa11.lock) differs only in
itoa version and registry checksum, from
`cargo +1.95.0 update --offline -p itoa --precise 1.0.11` on a copy.
The version choice follows [the earlier integer probe](../RE-002-node115-json-vec-integers-link/).
Both versions reproduce the outer entries and rows. The scalar ID and
set entries narrow from 495 and 1,522 bytes with 1.0.19 to the correct
extents, 387 and 1,277 bytes, with 1.0.11. Their loads ahead of the
integer calls still differ at four and thirteen literal bytes. The
434-byte `Serializer::serialize_u64` at 0x2ee1ee0 has 399 equal raw
bytes and all literals agree under 1.0.11. This discriminates between
the two probe builds only. It does not identify a unique version.

The fee writer and two-side array entry remain 385/384 and 604/384
bytes. The projected deployer, nested encodings, omitted fields, error
paths, unwind data and whole-node behavior remain unverified. No
captured code was run. The parent allocator comes from the original
Wave 13 graph. Upstream crates keep their licenses.

## Replay

Use two fresh roots, a primed offline Cargo cache and the project
Python dependencies. The Rust linker hook retains objects without
linking an executable. [Offline results](offline.log) compare 63 pairs
of captured objects. Crate archive hashes can depend on absolute paths.

```bash
set -eu
p=research/work-items/RE-002-node115-serde-outcome-questions
w=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness
d="$(mktemp -d)"
mkdir "$d/decimal"
cp -r "$w"/{Cargo.toml,bin_rj,lib_rj} "$d/decimal/"
cp "$p/itoa11.lock" "$d/decimal/Cargo.lock"
t=x86_64-unknown-linux-gnu
for i in 1 2; do
    CARGO_TARGET_DIR="$d/wave$i" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --release --offline --locked --target "$t" --manifest-path "$w/Cargo.toml"
    CARGO_TARGET_DIR="$d/dep$i" cargo +1.95.0 build --release --offline --locked \
        --target "$t" -p hl_node115_rmp_json_lib --manifest-path "$d/decimal/Cargo.toml"
    python3 -B "$p/build.py" --wave-release "$d/wave$i/$t/release" \
        --decimal-release "$d/dep$i/$t/release" --out "$d/clean$i"
    python3 -B "$p/rebuild.py" --objects "$d/clean$i"
done
for variant in old current decimal wrong; do
    diff -rq "$d/clean1/$variant/objects" "$d/clean2/$variant/objects"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
