#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-node115-l1-subaccount-writers
out=work/l1-subaccount-writers
base=research/work-items/RE-008-alt-vault-oracle-meta/harness
mkdir -p "$out"
sed '/^#\[derive(Serialize)\] struct Address/,$d' \
    research/work-items/RE-001-i3925-lower-subaccount-address-ser/harness/src/main.rs >"$out/hex.rs"
sed 's/rename = "m"/rename = "z"/' "$p/rows.rs" >"$out/other.rs"
for run in first second; do
    x=$(mktemp -d "$out/$run.XXXXXX")
    RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/=" cargo +1.95.0 build \
      -p rmp-serde --release --offline --locked -j4 --manifest-path "$base/Cargo.toml" --target-dir "$x"
    d="$x/release/deps"
    rust=(rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0
          --remap-path-prefix="$PWD/=" -Ldependency="$d" --extern serde="$(echo "$d"/libserde-*.rlib)")
    "${rust[@]}" --crate-type=rlib --out-dir "$x" "$out/hex.rs"
    cp -r src/node-runtime/vendor/rmp-serde-1.3.0 "$x/writer"
    # Keep the two observed calls per body. No changes to serializer logic.
    sed -i '680i\    #[inline(never)]' "$x/writer/src/encode.rs"
    grep -q 'fn serialize_newtype_struct' <(sed -n '681p' "$x/writer/src/encode.rs")
    "${rust[@]}" --crate-type=rlib --crate-name rmp_serde --out-dir "$x" \
       --extern rmp="$(echo "$d"/librmp-*.rlib)" --extern byteorder="$(echo "$d"/libbyteorder-*.rlib)" "$x/writer/src/lib.rs"
    rows() {
        mkdir "$x/$1"
        "${rust[@]}" --crate-type=bin --crate-name probe --emit=obj -Ccodegen-units=16 \
          --out-dir "$x/$1" --extern hex="$x/libhex.rlib" --extern rmp_serde="$2" "$3"
    }
    rows normal "$x/librmp_serde.rlib" "$p/rows.rs"
    rows stock "$(echo "$d"/librmp_serde-*.rlib)" "$p/rows.rs"
    rows other "$x/librmp_serde.rlib" "$out/other.rs"
    echo "$x" >"$out/$run.path"
done
