#!/bin/bash
set -eu
p=research/work-items/RE-005-node115-i3912-a
mkdir -p work
d=$(mktemp -d "$PWD/work/i3912-a.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=2
TARGET_DIGITS=$(python3 "$p/trace.py")
export TARGET_DIGITS
mkdir "$d/probe"
cp -R src/node115-alt-trading-action-serialize/{Cargo.toml,Cargo.lock,src,tests} "$d/probe/"
cp -R src/node-runtime/vendor/serde-1.0.229 "$d/serde"
sed -i 's/^mod content {/pub mod content {/' "$d/serde/src/private/ser.rs"
cd "$d/probe"
sed -i -e "s|path = \"\.\./node-runtime/vendor/serde-1.0.229\"|path = \"../serde\"|" \
       -e "s|path = \"\.\./n|path = \"$OLDPWD/src/n|g" Cargo.toml
mkdir -p examples
cp "$OLDPWD/$p/buffered.rs" examples/
cargo +1.95.0 run --offline --locked --quiet --example buffered -- original
cp "$OLDPWD/$p/order_c.rs" src/
sed -i '/^pub struct OrderWireSerde {/,/^}/ { /pub c: Option<Cloid>/i\    #[serde(serialize_with = "order_c")]
}' src/types.rs
echo 'include!("order_c.rs");' >> src/types.rs
cargo +1.95.0 run --offline --locked --quiet --example buffered -- adapted
cargo +1.95.0 test --offline --locked --quiet --lib --tests
