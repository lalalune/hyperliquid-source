# RE-002 · Vendored memchr dispatch, search and byte counts

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static offline comparison. Scope is all eleven differing vendored memchr FDEs in the [vendor census](../RE-002-node115-vendor-census/README.md) and [overflow census](../RE-002-node115-vendor-overflow-census/README.md). The two rustc sysroot memchr entries are outside this set.

Unmodified [memchr 2.8.2](https://crates.io/crates/memchr/2.8.2) reproduces all **4,408 of 4,408 caller bytes** from 4,226 equal before placement, a gain of 182. Each of the 47 signed four-byte fields has an independent destination. Zero trial assignments or rejected fields. Perturbing every destination by eight bytes breaks all eleven functions with 49 unequal bytes. The raw archive contains caller bodies in increasing address order. The JSON provides offsets, lengths, source and target hashes, fields, aliases and controls.

| Census | Starts (hex) | Equal bytes after placement |
| --- | --- | ---: |
| vendor | 4755c50, 4756010, 4756080, 4756330 | 511 |
| overflow | 4755ac0, 4755d40, 4755ec0, 47560f0, 4756370, 47565d0, 47569d0 | 3,897 |

## Address evidence

* Check every section and FDE length, unlinked digest, relocation width, offset, kind and addend against pinned census and registry records. Test all same-byte candidates. Six code references resolve to other registered bodies by matching the whole callee outside its own typed fields. In particular, the single-needle AVX2 wrapper at 0x4756330 binds to the **reverse** implementation. Its 61 unlinked bytes admit both directions. Only the reverse callee has a complete match (0x4755c50). Two-needle dispatch and its AVX2 wrapper select the forward implementations. The rejected aliases remain in the report.
* The source dispatch pointer is a zero eight-byte object with one absolute relocation to this same detector. Use the unique dynamic RELATIVE pointer to that detector and the unique GOT pointer to its storage. For the CPU cache, verify the separate `std_detect::detect_and_initialize` helper against its [census](../RE-002-node115-thinlto-std-vendor-census/README.md) hash and compiled section, then resolve its single cache slot as in the [BLAKE3 packet](../RE-002-node115-blake3-rust-link/README.md). Resolve the core overflow helpers using their compiled bodies, unique GOT pointers and the subtraction literal where necessary. No credit for these outside helpers.
* Extract the 19 source references to panic locations from the compiler's own descriptors. Map the crate root to the unique target path ending in `/z_vendor/memchr/<relative path>`. Require exactly one RELATIVE pointer, correct complete path length, line and column per location. Freeze all assignments in both versions before comparing measured operands. Write signed little-endian `S+A-P` and compare complete function bytes with no masks.
* The [2.8.3 control](https://crates.io/crates/memchr/2.8.3) reproduces the same unresolved bodies. Its AVX2 and SSE2 count locations use `src/arch/generic/memchr.rs` line 1215, column 13. No such descriptor exists. The 2.8.2 compiler uses line 1209, column 13, which has a unique match. The control preserves both unresolved fields, four unequal bytes apiece, and the nine other complete IDs. This discriminates between these two source layouts. It does not establish the original version, loaded CPU features, live dispatch state or whole-crate equivalence.

## Replay

Use Rust 1.95.0, GNU ar, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root with the crate files in `$crates`. The [2.8.2 source archive](https://static.crates.io/crates/memchr/memchr-2.8.2.crate) and [2.8.3 source archive](https://static.crates.io/crates/memchr/memchr-2.8.3.crate) are checked against their crates.io index SHA-256 values before extraction. The script compiles them independently in fresh temporary directories with default features and overflow checks. Existing wave 7 build objects supply separate core and detector helpers. Repeat with another target directory. Neither the captured node nor a generated executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-memchr-link
aux=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/enc" --manifest-path "$aux/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/enc/$target/release/deps" \
  "$crates/memchr-2.8.2.crate" "$crates/memchr-2.8.3.crate"
```
