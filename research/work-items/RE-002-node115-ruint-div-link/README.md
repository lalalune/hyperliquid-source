# RE-002 · ruint multi-limb division

[Two full FDEs](linked-code.bin) match all 15,201 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These are additions to the unregistered set at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. Static analysis only. Neither the node nor [the driver](division.rs) was executed.

| FDE address | Section bytes | Equal before linking | Wrong bytes with first record run | Wrong bytes with shifted placements |
|---|---:|---:|---:|---:|
| 0x1437400 | 9,327 | 9,183 | 0 | 52 |
| 0x144dde0 | 5,874 | 5,735 | 26 | 75 |

## Version evidence

The [earlier modular exponentiation comparison](../RE-002-node115-revm-modexp-link/README.md) found a 5,775-byte ruint 1.18.0 section, mismatched lengths and a seven-line shift for knuth.rs. It ranked 0x144dde0 ahead of 0x43c1f50 as a call target. The present build identifies 0x144dde0 independently. The 6,477-byte routine at 0x43c1f50 remains open.

I compared the published sources in ruint 1.18.0, 1.19.0, 1.20.0, 1.20.1, 1.21.0 and 1.21.1. The vendored source locations in node include knuth.rs at 141:36, string.rs at 72:24 and fmt.rs at 176:12. With 1.18.0 the corresponding positions are 134:36, 70:24 and 176:12. The 1.20.0 sources fit all three. Version 1.20.1 moves the fmt.rs location. These observations motivate a build hypothesis. They do not establish which Cargo graph or source revision was used for the complete node.

The [source archive](ruint-1.20.0.crate) is [ruint 1.20.0](https://static.crates.io/crates/ruint/ruint-1.20.0.crate), SHA-256 `f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970`, checked against the crates.io index. The [MIT notice](RUINT-LICENSE-MIT) is from the [revision recorded by the crate](https://github.com/alloy-rs/ruint/blob/0fccc1071272affc25d50887c24a9f9a97b746f4/LICENSE). The other compiled material includes [Rust 1.95.0](RUST-LICENSE-MIT). In a scratch copy of [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml), Cargo 1.95.0 update --offline -p ruint --precise 1.20.0 also changed transitive cpufeatures, windows-sys and rand dependency edges. The [lockfile patch](ruint.lock.patch) preserves that entire resolver output. The actual lock hash must match `74c354eabec4230badf8670b5061be535d743226bd6f2a8b2d5b38a164413e15`.

## Placement and controls

For discovery only, require a unique equal-length FDE for each div_rem_by_ref section with all bytes outside the source relocation fields equal. Each source panic record supplies its line, column and path suffix. The complete vendor string occurs once for each path. RELATIVE pointers to those strings, the path lengths and the line and column pairs give three copies of each of 13 records. The 13 records in each copy form a contiguous run of 24-byte records. Assign the runs in ascending code order, using the first two. The third run remains unassigned. This is a layout hypothesis tested against all bytes.

The 512-byte reciprocal table occurs exactly once in .rodata and has a single GOT entry. The other GOT slots come from dynamic imports and the prior named panic and helper placements. Compute all 26 PC32 and 46 GOTPCREL displacements in the compiler output using source addends and those placements. No measured displacement is used to assign its own destination. [The report](linked-comparison.json) records the individual placements, hashes, offsets and negative results. Final comparisons are unmasked. Advancing to the next record run and shifting the GOT placements by eight bytes rejects both functions with 127 byte differences. These results give no credit for the data, other arithmetic methods or entire dependency.

## Offline replay

Use Rust 1.95.0, the cached crates.io index and packages from sv2, Python 3.11+ with pyelftools 0.33, and GNU patch. Run from the repository root.

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-ruint-div-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ruint-div.XXXXXXXX")
cp -r "$r-thinlto-std-vendor-census/sv2" "$tmp/sv2"
patch "$tmp/sv2/Cargo.lock" < "$packet/ruint.lock.patch"
cache=index.crates.io-1949cf8c6b5b557f
original=${CARGO_HOME:-$HOME/.cargo}
export CARGO_HOME="$tmp/cargo"
mkdir -p "$CARGO_HOME/registry/cache/$cache"
ln -s "$original/registry/index" "$CARGO_HOME/registry/index"
python3 - "$original" "$tmp" "$cache" <<'PY'
from pathlib import Path
import sys,tomllib
root,tmp,index = sys.argv[1:]
cache = Path("registry/cache")/index
manifest = tomllib.loads((Path(tmp)/"sv2/Cargo.lock").read_text())
for pkg in manifest["package"]:
    crate = pkg["name"]+"-"+pkg["version"]+".crate"
    src = Path(root)/cache/crate
    dest = Path(tmp)/"cargo"/cache/crate
    if src.exists() and not dest.exists() and crate!="ruint-1.20.0.crate":
        dest.symlink_to(src.resolve())
PY
cp "$packet/ruint-1.20.0.crate" "$CARGO_HOME/registry/cache/$cache/"
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$tmp/sv2/Cargo.toml" --package ruint \
  --target "$target" --target-dir "$tmp/target" -j 3
d="$tmp/target/$target/release/deps"
set -- "$d"/libruint-*.rlib
test "$#" = 1
mkdir -p "$tmp/probe"
rustc +1.95.0 "$packet/division.rs" --crate-name probe --edition=2021 -O \
  -C overflow-checks=yes --extern ruint="$1" -L dependency="$d" \
  -L dependency="$tmp/target/release/deps" --out-dir "$tmp/probe" \
  -C codegen-units=16 -C save-temps -C lto=thin --target "$target"
python3 -B "$packet/rebuild.py" "$tmp/probe" "$tmp/sv2/Cargo.lock"
```

Two separate builds gave the same result.

```text
10e89e9adc008120632a4e14200fa8a40dedb35c0e9e5981017e3ca50e8ad41d  linked-code.bin
62a8f31a92affb01ba2275c683636c916bac0bf691e9c4f60e2e1794b9570fa9  linked-comparison.json
```
