# RE-002 · Rust writer dispatch and Unix closures

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [source sections after linkage](linked-code.bin) agree in all
1,039 bytes across 19 complete FDEs, up from 874 raw positions.
Five prior windows advance to exact. Fourteen new entries add 210
bytes to the denominator. The [aligned text](linked-text.bin) covers
all 30 adjacent FDEs from 0x5caca20 to 0x5cad7b0 exclusive, including
11 earlier exact methods and 271 linker padding bytes. The previously
credited methods are read from their hashed source images.

## Findings and controls

* The [verifier](rebuild.py) checks the six writer adapter tables
  through paired `write_char` and `write_fmt` RELATIVE entries, source
  headers, all four methods and their unwind shapes. Additional
  dispatch slots distinguish the small StringError methods and
  identify the two writer implementations sharing one raw shape.
  0x5caca20 is Vec and 0x5cad560 is Unix Stderr. The latter retains
  its existing rust-alloc ledger ID and dependency for continuity.
* The filesystem closure at 0x5cad750 shares its source body hash
  with rmdir and chroot. Only unlink links to every target byte.
  The import for rmdir is absent and chroot links differently.
  The readlink closure uses the unique section shape at 0x5ca0ef0.
  Its helper remains outside this comparison.
* The target's static data and dynamic relocation table constrain
  the vtable, literal and source location choices. The two I/O error
  records use [independent panic consumers](../RE-002-node115-crossbeam-epoch-link/README.md).
  No target operand value supplies a relocation. Each source relocation
  is applied before unmasked comparison. The [report](linked-comparison.json)
  retains 53 failed single-field or byte controls and 138 alternate
  placements, plus the three Unix closure outcomes.
* This interval does not establish all Rust dependencies, equivalence
  of the full data sections or a whole-node match. No probe or target
  executable was run.

## Offline replay

Use the Rust 1.95.0 toolchain with GNU as and ar, Rust LLD, Python
with pyelftools 0.33 and all locked archives cached. The
[Rayon lock, notices and logs](../RE-002-node115-rayon-link/README.md)
apply unchanged. Both source objects come from the MIT OR Apache-2.0
Rust sysroot, one before and one after ThinLTO.
[Both replays](offline.log) agree across those two build directories.

```sh
p=research/work-items/RE-002-node115-std-writers-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
