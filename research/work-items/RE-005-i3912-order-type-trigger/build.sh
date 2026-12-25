#!/usr/bin/env bash
# RE-005 #3912. Run in the repository root. No node, visor or probe execution.
set -euo pipefail
out=${1:?fresh directory under work/}
mkdir "$out"
p=$(dirname "$0")
triple=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
base=$out/deps
d=$base/$triple/release/deps
rustc +1.95.0 --version
sha256sum "$manifest" "${manifest%/*}/Cargo.lock" "$p"/*.rs
# Use the repository's locked graph only for the dependency libraries.
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_NET_OFFLINE=true cargo +1.95.0 build \
    --jobs 1 --target "$triple" --target-dir "$base" --offline --locked --release \
    --manifest-path "$manifest" -p node115-alt-trading-action-serialize -p tikv-jemallocator \
    -p serde -p serde_json -p rmp -p rmp-serde >"$out/build.log" 2>&1
flags=(--edition=2021 --target "$triple" -Copt-level=3 -Coverflow-checks=yes
       -Ldependency="$base/release/deps" -Ldependency="$d")
lib() {
    local f=("$d"/lib"$1"-*.rlib)
    test "${#f[@]}" = 1 && test -f "${f[0]}" || exit 1
    printf '%s' "${f[0]}"
}
for name in serde byteorder rmp tikv_jemallocator node115_alt_trading_action_serialize; do
    flags+=(--extern "$name=$(lib "$name")")
done
json=$(lib serde_json)
rmp=$(lib rmp_serde)
compile() {
    local path=$out/$1 file=$2 units=$3
    shift 3
    mkdir "$path"
    echo "compile $file ($units codegen units), $path"
    rustc +1.95.0 "${flags[@]}" --out-dir "$path" --extern serde_json="$json" \
        --extern rmp_serde="$rmp" --crate-name probe -Clto=thin -Ccodegen-units="$units" \
        -Csave-temps -Cllvm-args=-threads=1 "$@" "$file"
    # Keep the ET_REL objects. Other compiler intermediates can exceed 100 MiB per build.
    find "$path" -maxdepth 1 -type f ! -name 'probe.*.rcgu.o' -delete
}
compile json "$p/json.rs" 13
# Expose the fallible sink in a disposable copy of rmp-serde. Keep the two
# variant writers out of line to preserve their parent/child boundaries.
mkdir "$out/rmp"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0/{README.md,src} "$out/rmp/"
encode=$out/rmp/src/encode.rs
sed -i '692i\    #[inline(never)]
751i\    #[inline(never)]
s/^struct FallibleWriter/pub struct FallibleWriter/' "$encode"
stage() {
    rustc +1.95.0 "${flags[@]}" --out-dir "$out/rmp" --crate-name rmp_serde --crate-type rlib \
        -Cembed-bitcode=yes "$out/rmp/src/lib.rs" 2>"$out/rmp/stage.log"
    rmp=$out/rmp/librmp_serde.rlib
}
stage
compile ordinary "$p/order.rs" 13
# The valid Rust bool domain is {0,1}. Record both control-flow lowerings.
sed -i '424s/if self.se.config.is_named {/if u8::from(self.se.config.is_named) == 1 {/' "$encode"
grep -q 'if u8::from(self.se.config.is_named) == 1 {' "$encode"
stage
compile direct "$p/order.rs" 13
compile buffered "$p/order.rs" 13 --cfg buffered
compile forced "$p/order.rs" 13 --cfg buffered --cfg force_inline
# Independent owned-Vec Trigger probe, retaining the two Tpsl arms out of line.
compile owned research/work-items/RE-005-i3912-trigger-writers/trigger.rs 8
