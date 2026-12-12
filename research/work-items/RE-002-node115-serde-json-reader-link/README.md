# RE-002 · Eight JSON string readers

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static analysis only. This packet addresses all eight `serde_json::read` FDEs from the [overflow census](../RE-002-node115-vendor-overflow-census/README.md). It reproduces every complete caller from unmodified `serde_json` 1.0.140 with overflow checks. The original unresolved bytes match the registry at `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| Evidence | FDE starts (hex) | Original equal | Final equal | Additional beyond earlier partials | Shifted mismatches |
| --- | --- | ---: | ---: | ---: | ---: |
| Direct | 5c55f50, 5c567c0, 5c56dd0, 5c571d0 | 1,209 | 1,315 | 69 | 35 |
| Includes reserve trials | 5c56110, 5c56b60, 5c56f10, 5c572b0 | 3,189 | 3,381 | 131 | 66 |

The unmasked result is 4,696 of 4,696 caller bytes, up 298 against the registry and 200 beyond the [four earlier partials](../RE-002-node115-serde-json-helper-link/README.md). The separate 672 bytes of jump tables are excluded from both code counts. Source correspondence does not identify the original crate patch level or build graph.

## Address evidence

* Check whole source sections, typed relocations, hashes and unwind extents. Establish all proposed addresses before comparing any caller field. Each accepted field uses little-endian signed `S + A - P`. The archive stores every compiler byte after placement. No comparison mask is applied to these eight functions.
* Derive the five `read::error` destinations without inspecting a caller's branch displacement. Start from the unique reader position routine identified through four dynamic location records and the verified `Error::syntax` body. Clear every measured body from the outside-call search. Require all five edges in order, including ErrorCode drop, unwind and panic cleanup. The plain reader uses incoming field offsets 0, 8 and 16. This distinguishes it from deserializers with an embedded reader. Decode the compiled return form after `Error::syntax` and require exactly one matching wrapper across the outside candidates. The independent return forms are a tail jump, an 8-bit or 16-bit discriminant of 1, and a 64-bit discriminant of 0 or 2. The non-tail forms also store the returned error pointer at offset 8.
* This uniquely places the 14 reader error fields. The five wrappers themselves have different compiler bodies, with rebuilt lengths 206–220 and target lengths 70–82. They are structural anchors only. Their addresses, source hashes and lengths are listed separately in `reader_errors`.
* The two compiler-generated 84-way escape switches independently identify `0x946230` and `0x946380` by their entire destination vectors. Require the linked signed offsets to reproduce both complete tables. Match `memchr2_raw` through its object initializer, the unique detector FDE at `0x4756010`, the sole dynamic storage pointer at `0x64fdbf8` and the unique GOT slot at `0x64eb008`.
* Resolve location descriptors by vendored path, dynamic pointer, line and column. The duplicated increment location at line 570 is the final record of a unique seven-record contiguous suffix from the compiled reader object. All seven records point at the same filename. The nearest outside-reference hypothesis had predicted a different increment location. Its rejected bytes remain in `partial-comparison.json` under `superseded`.
* Other direct references use named imports, source-qualified helper bodies, unique GOT entries and whole constants. The 11 reserve calls have multiple compatible helper FDEs. Their trials use nearest independently decoded references outside all eight bodies. These 11 trials agree. Across the cohort 89 direct and 11 trial fields agree, with no open fields. Moving each target by eight bytes breaks every field, introducing 101 mismatched bytes. The partial archive is empty.

## Offline replay

Use Rust 1.95.0, GNU ar, Python 3.14 with pyelftools 0.33 and Capstone 5.0.7. Repeat in another empty build root. The unmodified wave 7 harness supplies runtime and error helper evidence. Neither a built harness nor the captured binary is run.

```sh
set -e
packet=research/work-items/RE-002-node115-serde-json-reader-link
vendor=research/work-items/RE-002-node115-vendor-overflow-census/extra
aux=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C overflow-checks=yes' cargo +1.95.0 build -j1 --offline --locked --release \
  --manifest-path "$vendor/Cargo.toml" --target-dir "$tmp/reader" -p serde_json@1.0.140
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/enc" --manifest-path "$aux/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/enc/$target/release/deps" "$tmp/reader/release/deps"
```
