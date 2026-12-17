# RE-002 · ruint radix parsing and StackString formatting

[Forty-eight full FDEs](linked-code.bin) match all 14,523 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These earlier windows gained 1,185 matching bytes. Static analysis at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. Neither the node nor the harness was run.

| Routine | FDEs | Before linking | Exact bytes | Wrong bytes with shifted placements |
|---|---:|---:|---:|---:|
| from_str_radix_pow2 and from_str_radix_chunked | 19 | 8,455 | 9,140 | 348 |
| FromStr::from_str | 3 | 393 | 417 | 24 |
| StackString::write_char | 12 | 3,390 | 3,614 | 138 |
| StackString::write_str | 14 | 1,100 | 1,352 | 108 |

[The comparison](linked-comparison.json) records the original IDs, offsets, source and linked hashes and all 304 relocations. The source hashes group one wave 2, two wave 3, 27 wave 4 and 18 wave 18 records into 15 sets. Sources are the [wave 2](../RE-002-node115-thinlto-wave2-census/census.json), [wave 3](../RE-002-node115-thinlto-wave3-census/census.json), [wave 4](../RE-002-node115-thinlto-wave4-census/census.json), [chrono and uint](../RE-002-node115-chrono-uint-wave18-census/census.json) and [revm and alloy](../RE-002-node115-revm-alloy-wave18-census/census.json) censuses. No additional FDEs are claimed.

## Build experiment

The earlier candidates included ruint 1.18.0 and 1.21.1. The earlier string.rs lines 70–71 lack the needed file records. In contrast, fmt.rs lines 176 and 183 are present at the earlier positions. The [division experiment](../RE-002-node115-ruint-div-link/README.md) identified 1.20.0 as a candidate for both sets. The source is the [original ruint archive](../RE-002-node115-ruint-div-link/ruint-1.20.0.crate), SHA-256 `f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970`. See [ruint's license](RUINT-LICENSE-MIT) and the [Rust license](RUST-LICENSE-MIT).

I changed the direct ruint version in a scratch [wave 3 harness](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) from 1.18.0 to 1.20.0. Cargo 1.95.0 update --offline -p ruint --precise 1.20.0 also resolved six ark 0.6.0 packages. The [manifest](wave3.toml.patch) and [lockfile](wave3.lock.patch) deltas preserve the scratch inputs. All 48 matches come from this single build. The original lockfile remains unknown.

## Placement and controls

The parser and writer groups require the same equal-length FDE sets as the compiler objects after excluding only source relocation fields for discovery. For PC32 fields, retrieve the compiled path suffix, line and column. Locate the unique matching vendor path in node, then find the full 24-byte records through RELATIVE pointers to its first byte. The parser records occur three times and the write_char records five times. The five copies of the UTF-8 panic helper match the compiled section outside its relocation fields. Assign these copies in the same order as the corresponding functions. The ten copies of the 102-byte write_str body give ten anchors for its paired file records. For the smaller write_str variants use the nearest such anchor. Only comparison of complete linked sections discriminates the equivalent candidate layouts.

Five FromStr sections in the source have identical bytes but different call targets. The node has three matching 139-byte FDEs. The callers at 0x49d7d43, 0x4abbdc6 and 0x49fa153 copy 8, 16 and 32 result bytes respectively on success. The replay checks each outside call and its stores and uses the corresponding upper bounds of 63, 127 and 255 in the compiled power-of-two parsers. This selects an independent pair of source callee symbols for each wrapper. Each call goes to the nearest verified parser copy of the matching kind.

The GOT references use the dynamic memcpy import, the earlier named addition-overflow placement and the multiply and right-shift overflow helpers rebuilt from the Rust 1.95.0 core archive. Those helpers must agree down to their unique message and panic_fmt references. The final 150 GOTPCREL, 136 PC32 and 18 PLT32 displacements follow from source addends and independent destinations. No measured displacement supplies its own destination. Final equality is unmasked.

Always selecting the first copy rejects 36 sections with 338 wrong bytes. Advancing to the next available copy or shifting fixed placements by eight bytes rejects all 48 with 618 wrong bytes. These results leave other formatting, serialization and arithmetic routines open. They do not establish the entire dependency graph or whole-ELF identity.

Two separate scratch builds gave identical code and placements. Their first reports differed only in the compiler-generated numeric suffixes of ThinLTO symbols. For example, the same internal symbol ended in `.llvm.1804606251653261646` and `.llvm.7211717306809179386`. The replay resolves complete ELF symbol names and omits only these numeric suffixes from the displayed names. Source section hashes, every linked byte and all destinations remain unmodified.

## Offline replay

Use Rust 1.95.0, the cached crates.io index and packages, GNU patch and Python 3.11+ with pyelftools 0.33. Run from the repository root. The harness produces unused import and unused mutability warnings.

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-ruint-text-link
div=$r-ruint-div-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ruint-text.XXXXXXXX")
cp -r "$r-thinlto-wave3-census/w3_revm41" "$tmp/w3_revm41"
patch "$tmp/w3_revm41/Cargo.toml" < "$packet/wave3.toml.patch"
patch "$tmp/w3_revm41/Cargo.lock" < "$packet/wave3.lock.patch"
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
manifest = tomllib.loads((Path(tmp)/"w3_revm41"/"Cargo.lock").read_text())
for pkg in manifest["package"]:
    crate = pkg["name"]+"-"+pkg["version"]+".crate"
    src = Path(root)/cache/crate
    dest = Path(tmp)/"cargo"/cache/crate
    if src.exists() and not dest.exists() and crate!="ruint-1.20.0.crate":
        dest.symlink_to(src.resolve())
PY
cp "$div/ruint-1.20.0.crate" "$CARGO_HOME/registry/cache/$cache/"
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$tmp/w3_revm41/Cargo.toml" \
  --target "$target" --target-dir "$tmp/w3" -j 3
python3 -B "$packet/rebuild.py" \
  "$tmp/w3/$target/release/deps" "$tmp/w3_revm41/Cargo.lock"
```

The replay must reproduce both digests.

```text
cee8c1003279a8f03ffe841608908153c5cde469dae076c76c3576782e90e26d  linked-code.bin
b22f1cc44b87fe44694eb4a9d934205c0768371a38d24a37f19e8bbedec26286  linked-comparison.json
```
