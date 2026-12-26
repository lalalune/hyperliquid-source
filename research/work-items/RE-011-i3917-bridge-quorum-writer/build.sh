#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
plain=research/work-items/RE-011-i3917-bridge-plain-writers
json=research/work-items/RE-011-i3917-bridge-json-release
lib=research/work-items/RE-011-i3917-bridge-plain-serde-json
(
    cd src/node-runtime/vendor
    grep -E '  (rmp-0\.8\.15|rmp-serde-1\.3\.0)/' "$here/../RE-011-i3917-bridge-plain-serde-json/library.sha256" | sha256sum -c --quiet
)
mkdir -p "$1"
out=$(cd "$1" && pwd)
p=$out/probe
mkdir "$p"
cp -R "$plain/probe/." "$p/"
sed -i -e "s|../../../../src/|$PWD/src/|g" -e '/^\[lib\]/,+2d' "$p/Cargo.toml"
{ cat "$p/lib.rs"; tail -n+2 "$p/main.rs"; } >"$p/merged.rs"
mv "$p/merged.rs" "$p/main.rs"
case ${2:-value} in
    value)
        sed -i '/^#\[derive(Serialize)\]$/{N;/pub struct HardQuorumPolicy/s/^.*\n//;P;D;}' "$p/main.rs"
        cat "$here/policy.rs" >>"$p/main.rs" ;;
    derive) ;;
    *) exit 2 ;;
esac
export CARGO_TARGET_DIR=$out/target CARGO_INCREMENTAL=0 RUSTFLAGS=-Csymbol-mangling-version=v0
cargo +1.95.0 rustc --bin vtmain --offline --release --locked --manifest-path "$p/Cargo.toml" \
    -- -Clinker="$PWD/$lib/link.sh"
mv "$CARGO_TARGET_DIR"/release/deps/vtmain-*.objs "$out/objects"
printf '0x420ccf0\n' >"$out/window"
python3 -B "$json/match.py" policy "$out/raw.gz" "$out/window" "$out/objects"
