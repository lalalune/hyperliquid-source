#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ "$1" =~ ^work/[a-zA-Z0-9_-]+$ ]] && [[ ! -e "$1" ]] || exit 2
rustc +1.95.0 -Vv
out=$1; d=$out/probe; mkdir -p "$d"
s=research/work-items/RE-001-node115-foundation-small-map-json-wave2
cp -r "$s"/{src,Cargo.lock,Cargo.toml,small_map,models.rs,pairs} "$d"
sed -i 's@node-runtime/vendor/serde_json-@global-constants/vendor/serde_json-@;s/1\.0\.154/1.0.152/g;s/^serde = "1.0.229"/serde = { version = "1.0.229", features = ["derive"] }/' "$d"/{Cargo.toml,Cargo.lock,small_map/Cargo.toml}
cargo +1.95.0 generate-lockfile --offline --manifest-path "$d/Cargo.toml"
echo "84705bcc42de6a2bc6e766e5183b9075a50b3d955a2f667bc99b36fe32757719  $d/Cargo.lock" | sha256sum -c -
sed -i '$d' "$d/models.rs"
echo '    m_52: Market, qty::Px;
    m_53: Market, other::OtherPx;
}' >> "$d/models.rs"
p="$d/pairs/src/lib.rs"
cat >>"$p" <<'RS'

#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord,serde::Deserialize)]
pub struct Market(pub u64);
RS
cat "$here/price.rs" >> "$p"
sed 's/\bqty\b/other/g; s/\bPx\b/OtherPx/g; s/keep_px_io/keep_other_io/g' "$here/price.rs" >> "$p"
sed -n "/^#\[no_mangle\]/,/^}/p" "$p" >> "$d/src/main.rs"
sed -i "/^#\[no_mangle\]/,/^}/d" "$p"
p="$d/src/main.rs"
cat >>"$p" <<'RS'
#[no_mangle]
pub fn keep_prices() {
    black_box([<qty::Px as Deserialize>::deserialize::<&mut Reader> as *const (), <other::OtherPx as Deserialize>::deserialize::<&mut Reader> as *const ()]);
}
RS
RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc \
    -j2 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet \
    --target-dir "$out/second" -- -Ccodegen-units=4 -Csave-temps -Clinker=true
