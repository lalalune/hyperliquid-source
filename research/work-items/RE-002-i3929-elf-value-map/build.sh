#!/usr/bin/env bash
set -eu
base=research/work-items/RE-008-alt-state-type-decoders/harness/artifacts
mkdir "work/$1"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 rustc --manifest-path "$base/b/Cargo.toml" \
    --target-dir "work/$1" --offline --locked --release -j4 -- -Csave-temps -Clinker=true
# Hold the profile and probe fixed and inline only Visitor::visit_string.
dir="$PWD/work/$1/inline"
mkdir "$dir"
cp -r "$base"/{Cargo.toml,Cargo.lock,l,b} "$dir/"
cp -r src/node-runtime/vendor/serde_core-1.0.229 "$dir/core"
sed -i "s|../../../../../src/node-runtime/vendor/serde_core-1.0.229|core|;s|../../../../../src/|$PWD/src/|;s|../../../../../research/|$PWD/research/|" "$dir/Cargo.toml"
python3 - "$dir/core/src/de/mod.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
lines = p.read_text().splitlines(keepends=True)
assert lines[1564].strip() == "#[inline]" and "fn visit_string<E>" in lines[1567]
lines[1564] = lines[1564].replace("#[inline]", "#[inline(always)]")
p.write_text("".join(lines))
PY
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 rustc --manifest-path "$dir/b/Cargo.toml" \
    --target-dir "$dir/out" --offline --locked --release -j4 -- -Csave-temps -Clinker=true
hashbrown="$PWD/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2"
RUSTFLAGS="--remap-path-prefix=$hashbrown=/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2" \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=6 cargo +1.95.0 rustc --manifest-path "$dir/b/Cargo.toml" \
    --target-dir "$dir/mapped" --offline --locked --release -j4 -- -Csave-temps -Clinker=true
