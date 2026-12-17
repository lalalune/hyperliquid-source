# RE-002 · ruint MessagePack serializers

[Six complete FDEs](linked-code.bin) match all 2,305 bytes of Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. They previously matched 1,950 bytes at checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. The [report](linked-comparison.json) retains each original source hash and target hash and records every new displacement. The comparison applies no masks. These are six earlier windows with 355 additional equal bytes.

| Wave | Start addresses | Bytes per FDE | Independently compiled caller |
| --- | --- | ---: | --- |
| 4 | `29fe6a0`, `4fb3080` | 330 | w3_matrix, ruint 1.20.0 |
| 4 | `29fe7f0`, `43c40a0`, `4fb2b40` | 454 | w3cs, ruint 1.21.1 |
| 3 | `43c43a0` | 283 | w3cs, ruint 1.20.0 |

## Rebuild inputs

The two [wave 3 experiments](../RE-002-node115-thinlto-wave3-census/) use the original Rust source, rmp-serde 1.3.0 and a scratch pin to rmp 0.8.14. In the earlier rmp 0.8.15 build a 1,201-byte write_str candidate failed. The 0.8.14 builds locate both the 1,201-byte implementation and a 1,184-byte implementation in two other FDEs.

The original w3cs dependency on ruint 1.21.1 recovers the 454-byte caller. Changing ruint to 1.20.0 leaves a 430-byte variant. The relevant support/serde.rs files differ only in a wrapped test comment. Conversely, the 431-byte 1.21.1 LowerHex misses. The [428-byte 1.20.0 formatter](../RE-002-node115-ruint-hex-link/README.md) identifies eight matching candidates. Use the closest of these to the caller. These are separate code-generation contexts. Neither the historical dependency graph nor all helper bodies are established.

The checked patches retain the offline Cargo 1.95.0 resolutions including indirect dependency changes. The matrix also uses [serde_json 1.0.151](https://static.crates.io/crates/serde_json/serde_json-1.0.151.crate), whose read.rs and de.rs line numbers agree with neighboring JSON panic records. The included archive matches its registry and lock SHA-256 `c841b55ecdae098c80dcae9cf767f6f8a0c2cdb3416bbef72181df4d0fe73f14`. Other releases also share those lines. The [division packet](../RE-002-node115-ruint-div-link/) supplies the ruint 1.20.0 archive. Upstream material retains its licenses.

## Independent placement

Identify functions by source length, complete target FDE bounds and every byte outside compiler relocations. Retain GOT destinations from dynamic relocations or the earlier named import checks. The index of outside references first clears all six measured FDEs. Select literal addresses and repeated helper instances from the nearest outside references, except the local byte-conversion helper, which uses the closest matching body. For fmt::Write, choose the qualified method table closest to the smaller [serializer's table](../RE-002-node115-ruint-serde-link/) in the same code neighborhood. The nearest complete support/serde.rs line 48 column 10 record and neighboring fmt::Error table supply the error path.

Limiting each rmp helper to matches of its own particular codegen unit leaves 24 unequal bytes in four bodies. Collect matching helpers by operation across all three builds, then choose the nearest outside branch to any candidate. For write_str, separate the two size groups at the largest gap in distinct FDE lengths, between 650 and 1,184. Use only the group containing the compiled helper. This identifies all 36 PC32, 27 GOTPCREL and 27 PLT32 fields without consulting their measured values. The negative control substitutes the next eligible candidate or shifts a unique address by eight bytes. It rejects all six with 214 unequal bytes.

## Offline replay

Use Rust 1.95.0, GNU patch, Python 3.11+ with pyelftools 0.33, and the local crates.io index and cached packages for the patched locks including rmp 0.8.14. Run from the checkout root.

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-ruint-msgpack-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ruint-msgpack.XXXXXXXX")
for name in w3cs-rmp14 csorig14 mx151
do
    base=w3cs
    if [ "$name" = mx151 ]; then base=w3_matrix; fi
    cp -r "$r-thinlto-wave3-census/$base" "$tmp/$name"
    if [ -f "$packet/$name.toml.patch" ]; then
        patch "$tmp/$name/Cargo.toml" < "$packet/$name.toml.patch"
    fi
    patch "$tmp/$name/Cargo.lock" < "$packet/$name.lock.patch"
done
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
for folder in ("w3cs-rmp14","csorig14","mx151"):
    manifest = tomllib.loads((Path(tmp)/folder/"Cargo.lock").read_text())
    for pkg in manifest["package"]:
        crate = pkg["name"]+"-"+pkg["version"]+".crate"
        if crate in ("ruint-1.20.0.crate","serde_json-1.0.151.crate"):
            continue
        src = Path(root)/cache/crate
        dest = Path(tmp)/"cargo"/cache/crate
        if src.exists() and not dest.exists():
            dest.symlink_to(src.resolve())
PY
cp "$r-ruint-div-link/ruint-1.20.0.crate" "$packet/serde_json-1.0.151.crate" \
  "$CARGO_HOME/registry/cache/$cache/"
target=x86_64-unknown-linux-gnu
for name in w3cs-rmp14 csorig14 mx151
do
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
      --manifest-path "$tmp/$name/Cargo.toml" --target "$target" --target-dir "$tmp/target" -j 2
done
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps" \
  "$tmp/w3cs-rmp14/Cargo.lock" "$tmp/csorig14/Cargo.lock" "$tmp/mx151/Cargo.lock"
```

The two target directories must give the same digests.

```text
a4517c30c2cb5aa09a8a66686c7e57ccf5221a5a42d928dff02e2da469dd28dc  linked-code.bin
9f8e3fd580dced4372a3e33867deaedf1190c991fe73ebc375a1c64009132d8b  linked-comparison.json
```
