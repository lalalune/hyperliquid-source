# RE-002 JSON object formatting and escaping

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Five registered `vendored-crates` functions from the [Wave 7 harness](../RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact/) match directly. The unchanged locked harness builds serde_json 1.0.154 and serde_core 1.0.229. All five sections are in the serde_json compiler objects. The two serialize_entry symbols are generic serde_core methods. This evidence does not establish the original versions or exact dependency graph.

| FDE start | Role | Original equal bytes | Linked equal bytes | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c507d0 | PrettyFormatter::end_object | 738 | 805 | 18 |
| 0x5c5b2d0 | serialize_entry with indentation | 1,299 | 1,415 | 33 |
| 0x5c5b860 | compact serialize_entry | 595 | 658 | 18 |
| 0x5c5bb00 | compact format_escaped_str | 1,539 | 1,654 | 31 |
| 0x5c5c180 | indented format_escaped_str | 1,540 | 1,654 | 31 |
| Total | | 5,711 | 6,186 | 131 |

## Placement

The replay checks the ELF digest, entire FDE intervals, source hashes, and compiler relocation roles. Each measured body is excluded when locating references. The [comparison](linked-comparison.json) records source intervals, target shifts, actual FDE extents and all accepted fields. All placements were fixed before the measured unmasked comparisons.

1. Three disjoint callers have unique matches across the retained intervals. Display at 0x5c4fba0 supplies 543 matching bytes, and the two collect_seq functions at 0x5c5a540 and 0x5c5ae60 supply 1,360 and 636. Every interval starts and ends on instruction boundaries in both bodies. Unmatched portions remain open, including differing register assignments and code lengths. These references place the common std I/O error constructor and drop, serde_json error constructor, allocator, overflow and unwind references. The 206-byte I/O drop has 77 compatible bodies, and the outside callers select 0x5c4f8b0. A separate complete core panic body has a unique GOT slot.
2. The two collect_seq callers reach distinct Value::serialize functions. Their series of recursive and escaped-string calls agree with the corresponding source series. One recurses once and calls the escaped writer twice. The other recurses twice and calls the escaped writer three times. The Value bodies differ in length from the templates and receive no exact credit. This separates the two escaped writers despite their identical 1,654-byte unlinked instructions. Both section alternatives are retained.
3. The three outside callers reference the preceding jump tables. Compiler order and section sizes predict the five measured methods' table bases at 0x945338, 0x946b1c, 0x946b5c, 0x946b7c and 0x946bdc. Their 84 entries link to exact instruction boundaries across 21 four-way tables. The instruction relocation addends identify every 16-byte subtable. The full table bytes agree and four-byte shifts fail. Ordered unmerged literal runs anchor the two copies of newline and closing brace, formatter error text, ESCAPE and HEX_DIGITS.
4. Two different runs of five ser.rs source positions match. Two external references within the first collect_seq function pick the run at 0x64c2758 and reject 0x64a1e40. The two-position run in the display unit independently fixes the end_object Location at 0x64c1fd0.
5. Place the 70 PC32, 25 PLT32 and 36 GOTPCREL fields using signed little-endian S+A−P. All 6,186 bytes compare equal without masks. The full-body control displaced by one byte fails in every row. Moving each address eight bytes produces 137 differing bytes. The 4,831 alternative substitutions give 14,523 mismatches. Exchanging the two escaped-string definitions with their respective bindings fails by nine and eight bytes. Corrupting one bit separately at every source byte fails or changes all 6,186 results.

These counts cover code only. The tables, surrounding functions, exception metadata and helper internals are outside the coverage claim. No new FDE or trial placements are credited.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, pyelftools, Capstone and an offline Cargo cache for the locked Wave 7 harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-serializer-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two available Wave 7 build directories gave identical output. Neither the captured node nor a probe executable was run.

```text
d7de492bee3c044cc43e5857237a1f98796b7b415a916491eb54261da5e28c27 source-code.bin
15055fb274b55fc7c1aad4675506f34405b9aee219100b8725f38c0f889d682d linked-code.bin
8f9c17feeddccfaf9a4a1e12769d99fabb1e5f9dfedb397f4139aeae7fb88ae8 linked-comparison.json
```
