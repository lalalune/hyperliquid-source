# RE-002 · Two IP growth methods and an additional resize caller

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [original rate probe](../RE-012-node115-rate-config/) produced
unequal lengths for the IP usage map and rejection set. The
[new Rust probe](growth.rs) exercises the same IpAddr and value
widths, including a fallible reserve with a runtime count. The
compiler keeps a common out-of-line capacity constructor at an LLVM
inline hint threshold of 290. Building with abort panic handling
eliminates cleanup calls in this probe. This is a local code
generation result. It does not identify the original node's panic
strategy or establish runtime behavior on unwind.

| FDE | Original probe | New unwind | New abort | Unmasked linked |
| --- | ---: | ---: | ---: | ---: |
| 0x4ef9b70 | 1,677 | 1,429 | 1,306 | 1,306 |
| 0x4efdc20 | 1,707 | 1,443 | 1,341 | 1,341 |
| 0x4efbdc0 | Unregistered | 1,443 | 1,341 | 1,341 |

The [comparison](linked-comparison.json) retains the two original
length mismatches and all three new unwind candidates. Both
1,296-byte linked [codec reserves](../RE-002-node115-hashbrown-codec-reserve-link/)
are excluded. They identify one shared 428-byte capacity
constructor at 0x4ef94a0 and two distinct key hashes.

The [IP callers](../RE-002-node115-hashbrown-transport-inserts-link/)
use 0x4e527a0. The extra 1,341-byte FDE shares the same compiler
section as the IP usage method. Its one outside caller at
0x595ec00 invokes 0x4e52940 before the call through 0x64eba00.
That binding replaces both key destinations for the additional
copy. Its original key type remains unknown. No target operand
from the three measured FDEs supplies any destination.

The [compiler sections](compiler-code.bin) agree at 3,868 of
3,988 bytes. Twenty-one direct placements raise that to 3,952.
Nine references from disjoint callers yield full equality.
All 30 shifted operands, 12 wrong destinations and 3,988 single-bit
changes fail. These counts exclude callees and do not imply a
complete library or ELF match.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-rate-growth-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
P=research/work-items/RE-012-node115-tcp-reports
cargo +1.95.0 build --manifest-path "$P/Cargo.toml" --release --offline --locked -j 2
deps="$tmp/build/release/deps"
for mode in abort unwind; do
  mkdir -p "$tmp/probe/$mode"
  rustc +1.95.0 --edition=2024 --crate-name growth -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
    --extern tikv_jemallocator="$deps/libtikv_jemallocator-116b970f0d36f4db.rlib" -L dependency="$deps" \
    --out-dir "$tmp/probe/$mode" "$packet/growth.rs" -Ccodegen-units=16 -Cllvm-args=-inlinehint-threshold=290 -Cpanic="$mode"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/probe"
```
