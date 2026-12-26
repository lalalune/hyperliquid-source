#!/bin/bash
# Stage only the probe. The libraries and the earlier probe stay unchanged.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
plain=$here/../RE-011-i3917-bridge-plain-serde-json
mkdir -p "$1"
out=$(cd "$1" && pwd)
(
    cd "$root/src/node-runtime/vendor"
    grep -E '  (rmp-0\.8\.15|rmp-serde-1\.3\.0)/' "$plain/library.sha256" | sha256sum -c --quiet
)
mkdir "$out/probe"
cp -R "$plain/harness/." "$out/probe/"
cd "$out/probe"
sed -e "s#@ROOT@#$root#g" -e '/^\[lib\]$/,+1d' Cargo.toml.in > Cargo.toml
# A binary crate keeps the local, generic address serializer behind a direct call.
{ cat src/lib.rs; sed '1d;s/h:://g' src/main.rs; } > src/combined.rs
mv src/combined.rs src/main.rs
rm src/lib.rs
sed -i 's/{Address, H160, H256}/{H160, H256}/' src/types.rs
sed -i 's/pub to: Address/pub to: AlternateAddress/g' src/users.rs
cat "$here/address.rs" >> src/types.rs
case ${2:-match} in
    match) ;;
    control) sed -i '/^#\[inline(never)\]/d' src/types.rs ;;
    *) exit 2 ;;
esac
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0
export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$out/probe=harness --remap-path-prefix=$root=."
cargo +1.95.0 rustc --quiet --offline --locked --release --bin h -- -Clinker="$plain/link.sh"
mv "$out"/target/release/deps/h-*.objs "$out/objects"
