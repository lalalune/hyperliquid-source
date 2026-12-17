# RE-002 · Rust file operations, thread cleanup and feature detection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) reproduce all 4,835 bytes in
12 complete FDEs. The source objects agreed in 4,462 raw positions.
Six prior entries advance to exact and six new entries add 349 bytes
to the denominator. The [aligned text](linked-text.bin) includes
seven earlier exact methods checked against their source images
and 75 generated padding bytes. Those entries receive no new credit.

| Start | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5ca0d20 | 0x5ca19c0 | 7 | 3,232 | 28 |
| 0x5ca53b0 | 0x5ca5650 | 9 | 672 | 37 |
| 0x5cad7b0 | 0x5cae3f0 | 3 | 3,136 | 10 |

## Findings and controls

* A [file-operation harness](probe/src/main.rs) preserves the Rust
  sysroot sections for recursive directory removal and Linux file
  copying through ThinLTO. The 0x5ca0ef0 callee of the earlier
  [writer packet](../RE-002-node115-std-writers-link/README.md) and
  its 1,164-byte recursive helper now link to all target bytes. The
  [switch table](linked-jump.bin) for the copy routine matches all
  38 source relocations at one aligned read-only address.
* The pthread destructor's unique RELATIVE pointer locates its key
  cell. The enabled splice and sendfile bytes immediately follow.
  The final std BSS byte follows the earlier DEBUG_PATH_EXISTS flag.
  The register method's verified template gives the destructor list
  at offset 48 in TLS. Rust LLD regenerates the CURRENT load and a
  neighboring-state control for the 288-byte destructor.
* Three Any methods have the same raw shape. Source and target
  vtable headers distinguish String, &str and unit. Their exact
  type words are individually unique in read-only data. A fourth
  dispatch slot identifies the short I/O error formatter.
* The probe emits CACHE and detect_and_initialize in that order.
  The detector has one fixed-byte candidate with a GOT entry. The
  preceding slot points at 0x6500098, the first aligned gap between
  GOT-referenced globals after the std tail large enough for the
  24-byte cache. This resolves the detector independently of caller
  instruction operands. The adjacent 13-byte xgetbv wrapper is an
  unrelocated core section in the std_detect archive.
* The [verifier](rebuild.py) links source fields before unmasked
  comparison. The [raw report](linked-comparison.json) retains 115
  rejected field shifts or byte mutations, 20 alternate bindings
  and 38 switch-entry controls. File layouts and the ordering of
  linker inputs are local hypotheses tested on these intervals.
  No full program, static data or original build identity is claimed.
  Neither the node nor the probes were executed.

## Offline replay

Use Rust 1.95.0 with its x86-64 Linux sysroot and LLD, GNU as and
ar, Python and pyelftools 0.33. Cache the locked crates first.
This [lock](probe/Cargo.lock) was resolved by copying the Tokio
runtime harness lock and running `cargo +1.95.0 metadata --offline
--format-version=1 --manifest-path "$p/probe/Cargo.toml"`.
Rust retains its [upstream notices](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
The [Rayon](../RE-002-node115-rayon-link/README.md) and
[Tokio](../RE-002-node115-tokio-runtime-link/README.md) source
pins, notices and build logs apply to shared inputs. The
[two offline replays](offline.log) use separate target directories.

```sh
p=research/work-items/RE-002-node115-std-files-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
