# RE-002 · Three stable quicksort sections in clap

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked methods](linked-code.bin) reproduce all 8,405 bytes in
three complete rust-core FDEs. The unlinked source sections agreed
at 8,173 positions. Existing IDs and raw source hashes are preserved
at 0x1678860, 0x1679300 and 0x1679ea0. There is no increase to the
denominator. The [aligned run](linked-text.bin) covers all 197 FDEs
from 0x1678860 to 0x168be60 exclusive, including the previous
[194 FDEs](../RE-002-node115-const-codecs-link/README.md). Total
length is 79,360 bytes with 1,460 bytes of padding.

## Independent placements

* The [compiler inputs](compile.py) retain Rust 1.95.0 stable
  quicksort in clap 2.34.0 codegen unit 15. Sections 44 and 50
  have identical relocatable bodies of 2,720 bytes. Section 47
  is the 2,965-byte middle body. Sections 38 and 40 are also
  identical before linkage, each 1,681 bytes of drift::sort.
  The labels of the equivalent copies follow local source order.
* The [verifier](rebuild.py) checks that the three adjacent drift
  methods each have four GOT references to one quicksort method.
  The three GOT entries occur after three driftsort_main slots
  and before two const-hex slots and ObjectIdentifier Display.
  Their order by first reference is 0x1678860, 0x1679ea0, 0x1679300.
  The last slot corresponds to the sole 1,937-byte drift body.
  This local order predicts all three direct calls from quicksort
  back to the correct drift bodies. No target instruction operands
  from any of the six bodies supply field values.
* The nine bytes of `mid > len` occur 44 times. The copy before
  one alignment byte and the adjacent six AVX2 constant bytes
  fixes its placement. The two quicksort.rs coordinates at
  0x6407590 and 0x64075a8 immediately precede the checked const-hex
  coordinates. Twelve other copies of each coordinate fail.
* The [report](linked-comparison.json) retains 58 failed individual
  field shifts and 209 competing placements, including swapped
  drift roles and recursive slots. Final comparisons are unmasked.
  The alias names do not establish the original generic types.
  Neither the node nor the probe was run. The original build and
  whole-node equivalence remain unresolved.

## Offline replay

The [paired logs](offline.log) use separate clean clap build directories.
Install Rust 1.95.0 with its Linux x86-64 sysroot and LLD, GNU as,
Python, Capstone 5.0.7 and pyelftools 0.33. Cache all locked archives
before replay. The [clap usage build](../RE-002-node115-clap-usage-link/README.md)
and [source lock](../RE-002-node115-clap-alloc-roles-link/clap.lock)
select clap 2.34.0 with default features disabled. The verifier checks
the package digest, commit and [license](clap-LICENSE-MIT). The
linked codec proof records the Rust license and remaining build inputs.

```sh
p=research/work-items/RE-002-node115-clap-quicksort-link
codec=research/work-items/RE-002-node115-const-codecs-link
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
bash "$codec/compile.sh"
python3 -B "$p/compile.py" "$d/clap"
python3 -B "$p/rebuild.py" --clap-dir "$d/clap/target/release/deps" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
