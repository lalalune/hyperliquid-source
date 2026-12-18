#!/bin/bash
# Work from a fresh copy. Keep the original harness and allocator intact.
set -euo pipefail
seed=research/work-items/RE-002-node115-deps-wave-content
jem=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
d=work/trail-115/"${1:?build name}"
test ! -e "$d"
mkdir -p "$d"
cp -r "$seed"/{Cargo.toml,Cargo.lock,src,u,jem} "$d/"
sed -i 's@node115-db/vendor/serde_json-1.0.157@global-constants/vendor/serde_json-1.0.152@;s/=1.0.157/=1.0.152/' "$d/Cargo.toml"
sed -i 's@^path = .*@path = "lib.rs"@' "$d/jem/Cargo.toml"
sed -i '625s/Text/Unvalidated<DecimalString>/;628s/Text/Unvalidated<DecimalString>/' "$d/src/payloads.rs"
case "$2" in
    base) cp "$jem" "$d/jem/lib.rs" ;;
    string) cp "$jem" "$d/jem/lib.rs"
        sed -i '625s/Unvalidated<DecimalString>/String/' "$d/src/payloads.rs" ;;
    visitor) cp "$jem" "$d/jem/lib.rs"
        sed -i -e "619r $(dirname "$0")/trailing.rs" -e '620,629d' "$d/src/payloads.rs" ;;
    *) exit 1 ;;
esac
cargo +1.95.0 update --manifest-path "$d/Cargo.toml" --offline -p serde_json
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" \
    CARGO_TARGET_DIR="$PWD/$d/out" cargo +1.95.0 rustc -j5 --offline --locked --release \
    --manifest-path "$d/Cargo.toml" --bin content
