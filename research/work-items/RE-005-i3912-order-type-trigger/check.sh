#!/usr/bin/env bash
# Compile and run only local Rust tests. Use the locked graph from build.sh.
set -euo pipefail
p=$(dirname "$0")
out=${1:?build directory}
triple=x86_64-unknown-linux-gnu
d=$out/deps/$triple/release/deps
flags=(--test --edition=2021 --target "$triple" -Copt-level=3 -Coverflow-checks=yes
    -Ldependency="$out/deps/release/deps" -Ldependency="$d")
lib() {
    local f=("$d"/lib"$1"-*.rlib)
    test "${#f[@]}" = 1 && test -f "${f[0]}" || exit 1
    printf '%s' "${f[0]}"
}
for name in serde serde_json node115_alt_trading_action_serialize tikv_jemallocator; do
    flags+=(--extern "$name=$(lib "$name")")
done
for mode in json buffered direct; do
    echo "Rust fixtures $mode"
    cfg=()
    rmp=$out/rmp/librmp_serde.rlib
    file=order
    case $mode in
        json) cfg=(--cfg json_profile); file=json; rmp=$(lib rmp_serde) ;;
        buffered) cfg=(--cfg buffered) ;;
    esac
    cat "$p/$file.rs" "$p/cases.rs" >"$out/cases.rs"
    rustc +1.95.0 "${flags[@]}" "${cfg[@]}" --extern rmp_serde="$rmp" \
        -Ccodegen-units=1 "$out/cases.rs" -o "$out/check"
    "$out/check" --test-threads=1
done
