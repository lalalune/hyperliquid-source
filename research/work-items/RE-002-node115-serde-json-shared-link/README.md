# RE-002 · JSON shared references in wave 20 B

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

The [published census](../RE-005-node115-wave20-serde-json-b-census/README.md) supplies 1,278 complete FDEs and 160 source templates. Every body starts with a raw mismatch against the registry at `a205a599e1880e5efa496af2209dd2cd450ad490`. Of these, 181 were already listed under the wave A identifiers with identical source and target hashes. The reports retain the registry identifier as `id` and the wave B alias as `census_id`. All counts are disjoint within this packet.

| Outcome | FDEs | Original equal bytes | After direct references | After accepted trials | Compared bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Complete | 61 | 24,098 | 24,533 | 26,191 | 26,191 |
| Partial | 1,217 | 230,157 | 236,201 | 249,441 | 257,017 |

The complete rows include 41 `serialize_entry`, 17 `SerializeStructVariant::end`, two `next_element` and one `SerializeStruct::end`. Eleven have wave A identifiers. **All 61 use a trial for at least one address.** Their compiler-derived bytes compare equal with no mask. Shared references alone do not establish which concrete Rust types the original binary used.

## Placement and controls

* Rebuild the unmodified harness with `serde_json` 1.0.154 and `serde_core` 1.0.229. Verify each named function section, length, unresolved compiler hash, kind, addend, offset and complete target FDE. Numeric LLVM clone suffixes are omitted from display names. No caller operand supplies its own destination.
* Direct references comprise 167 imports, 1,506 GOT references and six unique constants. The resolver uses the prior allocator and runtime anchors, matching helper FDEs outside compiler relocations and requiring a unique dynamic slot. The subtraction overflow helper has an independent message check. The helper search does not establish whole-helper equality.
* The 2,586 accepted branch trials and 1,611 accepted address trials use the closest decoded outside reference to a compatible helper, constant or 24-byte location record. All 1,278 measured functions are cleared from the reference search. The 747 and 768 unreachable arms can use neighboring records. Where the compiler references both the unreachable message and a location, require adjacent LEAs in the outside caller to bind the message and location together. All 674 pairs agree. Independent nearest-text lookup had 62 misses, preserved with predicted bytes in `superseded`.
* The reader trial checks a four-line `discard` hunk in the checksum-pinned 1.0.154 and 1.0.140 crates. The increment moved from line 570 to 597. The earlier line is a location hypothesis in the target's vendored path. It does not identify the original package version.
* Freeze candidate addresses before comparing 32-bit little-endian `S + A - P` fields. Of 7,934 relocations, 5,876 agree. Moving every accepted target by eight bytes breaks every checked field, with 592 differing bytes in complete bodies and 5,476 in accepted fields of partial bodies.
* Keep 44 rejected trials in `rejected`, including 26 integer writer calls and six reader locations. These and the other 2,014 unresolved fields retain their original compiler bytes. The 1,051 generic calls and 645 unbound literals include synthetic harness types and keys. No target strings are copied into those gaps. The closest six partials differ in two bytes each at identifiers ending in `173e420`, `25b0d90`, `2ebe440`, `2ec6f70`, `2ec9560` and `466e060`.

`linked-code.bin` and `partial-code.bin` contain raw compiler sections in the order and offsets of their respective JSON reports. The shared data, external callees, concrete type graph, original build and whole ELF remain open. Upstream notices accompany the comparison.

## Offline replay

Use Rust 1.95.0, Python 3.14 with pyelftools 0.33 and Capstone 5.0.7, the two archived crates in the Cargo cache and the existing locked harness. Repeat with a second empty target directory for the independent build. No node or harness executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-serde-json-shared-link
source=research/work-items/RE-005-node115-wave20-serde-json-b-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show a205a599e1880e5efa496af2209dd2cd450ad490:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/build" --manifest-path "$source/harness/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/build/$target/release/deps" "$tmp/registry.json"
```
