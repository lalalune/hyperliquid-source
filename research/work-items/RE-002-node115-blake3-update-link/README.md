# RE-002 · BLAKE3 Hasher::update

The [linked function](linked-code.bin) matches all 2,350 bytes at 0x160b3a0 in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This is one previously unregistered FDE, `node115-blake3-update-160b3a0`. The [comparison](linked-comparison.json) records the rejected candidate, original section hash, field destinations, controls and aggregate check. Static analysis only at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`.

## Evidence

The [earlier replay](../RE-002-node115-blake3-rust-link/README.md) found a 1,792-byte Hasher::update from the [runtime archive build](../RE-002-node115-rust-tls-runtime-census/rt_rlib_tls_ovf/Cargo.toml). Its code length alone rules it out. I wrote a small [compile-only driver](probe.rs) that exercises incremental updates and both output interfaces. It links the existing [sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml) rlib using Rust 1.95.0 ThinLTO and overflow checks. This retains a 2,350-byte implementation with subtree reduction code inlined. The probe and the captured node were never executed. The compiled material comes from [BLAKE3 1.7.0](BLAKE3-LICENSE-CC0), [arrayvec 0.7.8](ARRAYVEC-LICENSE-MIT) and [Rust](RUST-LICENSE-MIT).

A single FDE matches all fixed bytes after excluding only the compiled relocation fields for discovery. The unlinked object already agrees at 2,143 positions. Seven PLT32 calls, 26 GOTPCREL fields and 19 PC32 references account for all differences. The replay uses the independently compiled branch tables, source files and line records, the capacity error vtable with a 32-byte payload, and the [previously linked assembly](../RE-002-node115-native-dependency-recovery/README.md). The common unwrap message is placed next to the compiled slice panic text and aligned sizes. The final comparison uses all bytes. Taking the first message copy instead leaves six differences. Alternative addresses and eight-byte offsets leave 58 differences.

## Local coverage check

The reconstruction also compares the entire half-open interval [0x1609ab0, 0x160e1f9). It combines 17 earlier linked FDEs, this new routine and two independently rebuilt portable compression routines already exact in the [vendor](../RE-002-node115-vendor-census/census.json) and [overflow](../RE-002-node115-vendor-overflow-census/census.json) censuses. The resulting list equals all 20 FDE starts in the local range. The script supplies 0xcc fill to the next 16-byte alignment between bodies and checks the resulting 18,249 bytes. SHA-256 is `bd196de9c7f385de711dd7ee5b0313bf1ba2c7a938afec01c4227e33e123d7de`. This comprises 18,101 body bytes and 148 padding bytes. Only the 2,350 new function bytes count toward new coverage. This bounded result leaves other possible code, data, full dependency and whole-image equivalence open.

## Offline replay

With cached crates, Rust 1.95.0 and pyelftools 0.33, from the repository root run

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-blake3-update-link
work="$PWD/work/blake3-update"
mkdir -p "$work/driver"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j 3 \
  --manifest-path "$r-thinlto-std-vendor-census/sv1/Cargo.toml" \
  --target x86_64-unknown-linux-gnu --target-dir "$work/sv1"
cargo +1.95.0 build --offline --locked --release -j 3 --package blake3@1.7.0 \
  --manifest-path "$r-rust-tls-runtime-census/rt_rlib_tls_ovf/Cargo.toml" \
  --target-dir "$work/runtime"
deps="$work/sv1/x86_64-unknown-linux-gnu/release/deps"
set -- "$deps"/libblake3-*.rlib
test "$#" = 1
rustc +1.95.0 "$packet/probe.rs" --edition=2021 -O -C lto=thin -C save-temps \
  -C overflow-checks=yes --extern blake3="$1" -L dependency="$deps" --out-dir "$work/driver" \
  -C codegen-units=8 -C linker=cc --target x86_64-unknown-linux-gnu
python3 -B "$packet/rebuild.py" "$work/driver" "$work/runtime/release/deps"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Independent driver builds using fresh and separately archived rlibs reproduced both hashes.

```text
718fea7a4a812a1427c8f31251273982582b000fe8950a75a9d0d83de4144b6a  linked-code.bin
85937e775ef1ec86fa6bdf620b2195d708a7678b5281d16b799c11931594f73e  linked-comparison.json
```
