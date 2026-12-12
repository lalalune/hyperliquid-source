# RE-002 · Hex decoding and ASN.1 object identifiers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) reproduce all 3,877 bytes
of eight complete FDEs. Before linkage 3,581 bytes agreed. Seven
existing vendored-crates rows advance to exact with the same IDs and
unlinked hashes. Only the Display shim at 0x167b550 adds to the denominator.
Its complete FDE covers nine rust-core bytes.

The [aligned image](linked-text.bin) covers all 194 FDEs in
0x167a940 through 0x168be60 exclusive, a total of 70,944 bytes with
1,449 bytes of linker padding. The new prefix contains 4,600 bytes
in ten FDEs plus 73 bytes of padding. Two previous integer Debug
formatters were rebuilt independently, with no additional credit.
The following [184 FDEs](../RE-002-node115-std-float-link/README.md)
use their previously checked source image. Arcs::try_next ends
immediately before the three packed assertion shims.

## Evidence and controls

* The [compiler probe](probe/src/main.rs) retains four const-hex
  1.14.0 methods and six methods in the const-oid 0.9.6 unit.
  Formatting ObjectIdentifier with Debug retains a Display forwarding
  method for a reference. The latter calls the single GOT slot for
  the complete ObjectIdentifier Display at 0x167b740. The two
  integer Debug implementations lead to separate vtables for the
  u32 and u8 fields of the Error enum.
* The [verifier](rebuild.py) checks the 256-byte hexadecimal lookup
  table and merged SIMD words, then uses the independently established
  [std_detect slots](../RE-002-node115-std-files-link/README.md).
  An eight-arm [switch table](linked-jump.bin) fills the interval
  between the hexadecimal lookup table and the Error labels.
  Three contiguous vtables and eight source locations form a single
  group. The enumerate.rs record at 0x64075f0 is the sole candidate
  between the const-hex and iterator.rs coordinates. All 22 other
  placements fail.
* The [comparison](linked-comparison.json) records 77 failed field
  shifts for the eight new matches, 13 for the two prior Debug methods,
  87 alternate placements across the ten bodies and eight failed table
  mutations. Every final comparison is unmasked. No code operand
  supplies any relocation value. Neither the node nor the probe was run.
  The source versions reproduce these sections. They do not establish
  unique release versions or the complete original build.

## Offline replay

Use Rust 1.95.0, its Linux x86-64 sysroot and LLD, GNU as, Python
and pyelftools 0.33. Cache the locked archives before replay.
The [lock](probe/Cargo.lock) was derived from the
[float probe lock](../RE-002-node115-std-float-link/probe/Cargo.lock)
with `cargo +1.95.0 metadata --offline --format-version=1 --manifest-path
"$p/probe/Cargo.toml"`. [Both build logs](offline.log) use separate
target directories. The script verifies the archived commits and
upstream terms for const-hex ([MIT](const-hex-LICENSE-MIT),
[Apache-2.0](const-hex-LICENSE-APACHE)) and const-oid
([MIT](const-oid-LICENSE-MIT), [Apache-2.0](const-oid-LICENSE-APACHE)).
The linked float proof records the upstream Rust license and
the build inputs for the shared harnesses.

```sh
p=research/work-items/RE-002-node115-const-codecs-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
assert=research/work-items/RE-002-node115-std-assert-link
fmt=research/work-items/RE-002-node115-std-formatters-link
float=research/work-items/RE-002-node115-std-float-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
bash "$assert/compile.sh"
bash "$fmt/compile.sh"
bash "$float/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
