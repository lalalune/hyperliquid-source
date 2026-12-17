set -euo pipefail
q=research/work-items/RE-012-node115-peer-response-queue/initial-link
for out in "$@"; do
    deps=$out/x86_64-unknown-linux-gnu/release/deps
    libs=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#libs[@]}" = 1
    rustc +1.95.0 "$q/probe.rs" -O -C overflow-checks=yes -C lto=thin \
        -C save-temps -C symbol-mangling-version=v0 -L dependency="$deps" \
        --extern tikv_jemallocator="${libs[0]}" --out-dir "$out"
done
