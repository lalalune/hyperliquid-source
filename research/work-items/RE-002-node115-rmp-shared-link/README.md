# RE-002 · shared rmp-serde references

[37 complete functions](linked-code.bin) match all 6,725 bytes of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The original compiler objects matched 6,378 bytes. The [exact comparison](linked-comparison.json) records each function, its archive offset, the original and linked hashes, and the predicted destinations. The 37 cover 18 JSON monomorphs, six wave 14 serializers, six ThinLTO wave 4 records, five wave 20 A records and two zforks wave 4 records.

The denominator is the 863 raw-differing rmp-serde windows at `9457599671a2f9d7f9c8d9904b05ec9d42d9052f` outside any_inner, any_num and the [109 matched serializers](../RE-002-node115-rmp-serializer-link/). All original source hashes and exact unwind extents were recovered in the paired offline builds.

| Outcome | FDEs | Equal before | Equal after | Total bytes | Placed fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| Exact | 37 | 6,378 | 6,725 | 6,725 | 97 |
| [Partial](partial-code.bin) | 796 | 543,387 | 561,778 | 574,359 | 4,645 |
| No placement | 30 | — | — | — | 0 |

## Evidence

The compiler supplies each zero-filled relocation, ELF addend and source section. Match the earlier source hash, then fix the candidates independently of the measured fields. Identical unlinked bodies can represent several monomorphizations. The chosen symbol identifies a replay witness only.

* For direct calls, match the compiler helper outside its relocation fields to full FDEs. For GOT references require one matching slot. The [ruint placement code](../RE-002-node115-ruint-serde-link/rebuild.py) resolves Rust allocation helpers, jemalloc, memcpy and the unwinder.
* Find descriptors from the literal and tag, or from the vendor path suffix, line and column. Check dynamic relative pointers. For repeated targets, remove all 863 callers before searching for outside references and select the nearest supported candidate. Decode the supporting LEA, call or jump from the containing FDE start.
* Rebuild the [51 jump tables](linked-tables.bin) from the individual compiler PC32 offsets. Each complete offset vector has a unique location in read-only data. These 3,416 data bytes are separate from the code totals. Six tables belong to exact functions.

The raw comparisons apply no masks. Across 8,670 fields, 4,742 predictions match and 3,928 remain unresolved. Shifting every accepted destination by eight bytes rejects each, changing 97 exact-code bytes and 4,776 bytes in accepted fields of partial functions. The [partial comparison](partial-comparison.json) retains 70 rejected predictions covering 46 short-read descriptors, 14 expected-tuple literals, seven other literals and three string locations. Their fields stay zero, as do unplaced calls and data. The earlier serializer negatives stand. This leaves 826 whole functions open in this cohort, including generic serialization and visitor dispatch, and does not establish the original crate graph.

## Offline replay

Run the [ruint MessagePack setup](../RE-002-node115-ruint-msgpack-link/README.md#offline-replay) through the three Cargo builds, retaining its shell variables. The remaining inputs are the original locked harnesses below. Use the cached crates, Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. No generated executable or captured node is run.

```sh
set -e
packet=$r-rmp-shared-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show 9457599671a2f9d7f9c8d9904b05ec9d42d9052f:research/byte-windows.json > "$tmp/baseline.json"
export CARGO_HOME="$original" RUSTFLAGS='-C save-temps'
for wave in a b c
do
    cargo +1.95.0 build --release --offline --locked --target "$target" --target-dir "$tmp/enc" \
      --manifest-path "research/work-items/RE-005-node115-wave20-rmp-serde-$wave-census/harness/Cargo.toml" -j2
done
for folder in ser-encode-wave14-census/harness rmp-serde-opaque-containers-census/harness \
              rust-vendor-wave7-census/w7_serde_json_rmp_exact
do
    cargo +1.95.0 build --release --offline --locked --target "$target" --target-dir "$tmp/enc" \
      --manifest-path "$r-$folder/Cargo.toml" -j2
done
for stem in std-visitors json-monomorph
do
    cargo +1.95.0 build --release --offline --locked --target "$target" --target-dir "$tmp/dec" \
      --manifest-path "$r-rmp-serde-$stem-census/harness/Cargo.toml" -j2
done
python3 -B "$packet/rebuild.py" "$tmp/baseline.json" "$tmp/enc/$target/release/deps" \
  "$tmp/dec/$target/release/deps" "$tmp/target/$target/release/deps" \
  "$tmp/w3cs-rmp14/Cargo.lock" "$tmp/csorig14/Cargo.lock" "$tmp/mx151/Cargo.lock"
```

The two independently built sets gave identical digests for both code archives, the table archive and both reports. The harnesses can warn about unused macros and dead code. Upstream licenses are retained alongside the generated evidence.
