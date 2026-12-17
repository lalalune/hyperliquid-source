#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-multisig-outer-writers
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
target=x86_64-unknown-linux-gnu
t="$PWD/work/action-wire-115/domain-proof/target"
out="$PWD/work/action-wire-115/multisig-outer"
mkdir -p "$out"
export VARIANTS="$out/variants.rs"
# Reuse the same dispatcher scaffolding from the prior Rust harness.
python3 - "$VARIANTS" <<'PY'
import sys
from pathlib import Path
s = Path("research/work-items/RE-005-i3912-multisig-tagged-rmp/driver.rs").read_text()
start = s.rindex("    #[derive(Serialize)]", 0, s.index("    pub struct UsdSendAction"))
end = s.index("\n}\n", s.index("    pub enum Action"))
Path(sys.argv[1]).write_text(s[start:end] + "\n")
PY
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
CARGO_TARGET_DIR="$t" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --manifest-path "$base/Cargo.toml" \
    --offline --locked --target "$target" --release -p ethers-core -p tikv-jemallocator -p serde -p rmp-serde
deps="$t/$target/release/deps"
args=(-L dependency="$deps" -L dependency="$t/release/deps")
for name in ethers_core serde rmp_serde tikv_jemallocator; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
for build in first second; do
    mkdir -p "$out/$build"
    for kind in collection sequence; do
        mode=()
        if [[ "$kind" == collection ]]; then mode=(--cfg collection); fi
        rustc +1.95.0 --target "$target" --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
            -Clto=thin -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs --crate-name multisig_outer "${args[@]}" \
            "${mode[@]}" -o "$out/$build/$kind" "$d/outer.rs"
        echo "$build $kind"
        "$out/$build/$kind"
        nm -S "$out/$build/$kind" | grep 'MultiSigAction.*9serialize'
    done
done
