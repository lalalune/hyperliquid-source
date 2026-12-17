# RE-002 · MessagePack encoder placement

All 68 rmp-labeled FDEs at checkout `9457599671a2f9d7f9c8d9904b05ec9d42d9052f` match Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Four Marker::to_u8 functions already matched all 312 bytes and receive no additional credit. The [raw archive](linked-code.bin) contains the other 64 existing windows and seven additional complete FDEs. The [field report](linked-comparison.json) records all 389 PLT32 and ten GOTPCREL placements and retains the four unchanged hashes separately.

| Scope | FDEs | Initial equal bytes | After placement |
| --- | ---: | ---: | ---: |
| ThinLTO waves 2–5 and zforks wave 4 | 31 | 9,448 | 9,815 |
| Wave 20, excluding unchanged markers | 33 | 18,421 | 19,163 |
| Additional FDEs | 7 | 6,048 | 6,250 |

The earlier registered functions gain 1,109 equal bytes. The additional starts are `41c5b90`, `41c5d30`, `41c6110`, `57ce100`, `57ceba0`, `57cefb0` and `57cf860`. The new FDEs implement independent write_bin_len, write_str, write_array_len and write_map_len variants. Every final comparison uses complete bytes with no normalization.

## Source and controls

The unmodified [Wave 20 harness](../RE-005-node115-wave20-rmp-serde-a-census/) and three [ruint scratch builds](../RE-002-node115-ruint-msgpack-link/README.md) compile rmp 0.8.14. The [sv1 harness](../RE-002-node115-thinlto-std-vendor-census/sv1/) compiles rmp 0.8.15. Several 0.8.14 objects also recover the original source hashes recorded for 0.8.15. The results identify these particular compiled functions. They leave the exact historical release, complete library scope and final ELF unresolved.

For each independently compiled section, check every byte outside compiler relocations against candidate FDEs of the exact same length. Erase all 75 measured FDEs from the outside-reference search before proposing any call placement. Repeated allocator helpers are selected by the closest outside call or jump to a matching implementation. Resolve memcpy through the dynamic import. Marker and local rmp writers use the nearest matching code body. No measured operand supplies a destination.

Limiting writer callees to the caller's own compiler instance leaves one wrong write_bin_len placement and six unresolved write_u16, write_u32 or write_u64 references, with 16 different bytes in three callers. For each operation collect all independently matched helper bodies. Separate short and long implementations at the largest gap in their distinct lengths. Choose the nearest qualified callee on the same side as the source helper. Changing all fields to the next eligible address or displacing unique choices by eight bytes rejects all 71 bodies with 1,368 differences.

## Offline replay

Use Linux x86-64, Rust 1.95.0, cached registry packages and Python 3.11+ with pyelftools 0.33. The sv1 build needs OpenSSL 3 headers and libraries. The test used the Arch Linux openssl-3.6.5-1-x86_64.pkg.tar.zst archive with SHA-256 `be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc`. That local build dependency does not establish the node's OpenSSL library identity.

Follow the [MessagePack serializer replay](../RE-002-node115-ruint-msgpack-link/README.md#offline-replay) through its three Cargo builds. Retain the same variables and object directory. If the default OpenSSL headers are incompatible, extract the cached OpenSSL 3 archive with bsdtar under the scratch directory and set OPENSSL_DIR to its usr subdirectory.

```sh
set -e
packet=$r-rmp-encode-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
export CARGO_HOME="$original" RUSTFLAGS='-C save-temps'
wave=research/work-items/RE-005-node115-wave20-rmp-serde-a-census
cargo +1.95.0 build --offline --locked --release -j2 \
  --manifest-path "$wave/harness/Cargo.toml" --target "$target" --target-dir "$tmp/enc"
cargo +1.95.0 build --offline --locked --release -j2 \
  --manifest-path "$r-thinlto-std-vendor-census/sv1/Cargo.toml" --target "$target" --target-dir "$tmp/sv"
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps" \
  "$tmp/w3cs-rmp14/Cargo.lock" "$tmp/csorig14/Cargo.lock" "$tmp/mx151/Cargo.lock" \
  "$tmp/enc/$target/release/deps" "$tmp/sv/$target/release/deps"
```

Expected outputs follow.

```text
a42883f07295ea15c559b7c35269bf519b1796472a69b75de126487b7dffe2b3  linked-code.bin
3b38eac43e897ec8c3096c84a58072212ca80c09ce98cb1ea32447f920db4897  linked-comparison.json
```

## Wave 20 verification

RE-002 was blocked when registering these 33 Wave 20 encoder matches.
The existing `RE-001-node115-wave20-consolidation/consolidate.py --verify`
stopped with `registered Wave-20 windows differ from the merge plan`.
It could replay the earlier placements, but had no rule for the mixed
encoder archive or its source hash and control fields. The replay now
checks the whole archive digest, applies only the 33 rmp-serde-a rows,
and rechecks each original source, control, length and linked hash.
The original packets and the priority merge are unchanged.

```text
$ python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
VERIFY OK: 8489 merged / 2745892 B, 839 skipped / 311717 B
```
