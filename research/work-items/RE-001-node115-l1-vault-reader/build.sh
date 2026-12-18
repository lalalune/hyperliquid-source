#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-node115-l1-vault-reader
h=research/work-items/RE-008-alt-vault-oracle-meta/harness
out=work/l1-vault-reader
mkdir -p "$out"
sed -e 's/Parent {/Parent(VaultParentData),\n}\n\n#[derive(Deserialize)]\npub struct VaultParentData {/' -e '/^    },$/d' "$p/reader.rs" >"$out/newtype.rs"
sed "s/Child,/Other,/" "$p/reader.rs" >"$out/renamed.rs"
for run in first second; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/=" cargo +1.95.0 build -p rmp-serde --release --offline --locked -j4 \
        --manifest-path "$h/Cargo.toml" --target-dir "$root"
    d="$root/release/deps"
    compile_reader() {
        mkdir -p "$root/$1"
        rustc +1.95.0 --remap-path-prefix="$PWD/=" --crate-name probe --crate-type=lib --edition=2021 -O -Coverflow-checks=yes \
            -Ccodegen-units="$2" -Csymbol-mangling-version=v0 --emit=obj --out-dir "$root/$1" \
            -Ldependency="$d" --extern serde="$(echo "$d"/libserde-*.rlib)" \
            --extern rmp_serde="$(echo "$d"/librmp_serde-*.rlib)" "$3"
    }
    compile_reader reader 4 "$p/reader.rs"
    compile_reader single 1 "$p/reader.rs"
    compile_reader newtype 4 "$out/newtype.rs"
    compile_reader renamed 4 "$out/renamed.rs"
    echo "$root" >"$out/$run.path"
done
