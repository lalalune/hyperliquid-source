#!/usr/bin/env bash
# Capture only complete post-ThinLTO object files. No target or probe execution.
set -euo pipefail
mkdir "$1"
d=$(cd "$1" && pwd)
w=research/work-items
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 TMPDIR="$d" RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="$d/target"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cat >"$d/collect" <<'SH'
#!/usr/bin/env bash
set -eu
for file in "$@"; do
    if [[ "$prefix" == hl_i3929_tr2_bin && "$file" == *.rcgu.o ]]; then
        cp "$file" "$group"
        continue
    fi
    case "$file" in
        *."$prefix"*.rcgu.o) cp "$file" "$group";;
    esac
done
test -n "$(find "$group" -name '*.o' -print -quit)"
SH
chmod +x "$d/collect"
run() {
    root=$1
    export prefix=$2 group="$d/$3"
    shift 3
    mkdir "$group"
    echo "$prefix $group $*"
    (cd "$w/$root" && cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc \
       --release --offline --locked --manifest-path Cargo.toml -p "$prefix" -j1 -- \
       -Clinker="$d/collect" "$@")
    du -sh "$d" "$group"
}
run RE-002-node115-rayon-user-rows/harness rayon_user_rows users \
    -Csymbol-mangling-version=v0 -Ccodegen-units=5 \
    --cfg=d0 --cfg=d3 --cfg=d7 --cfg=d8 --cfg=d11 --cfg=d12 --cfg=d15 --cfg=d16 --cfg=d17 \
    --cfg=f0 --cfg=f1 --cfg=f2 --cfg=f3 --cfg=f4 --cfg=f5 --cfg=f6 --cfg=f7 --cfg=g1 --cfg=g2 \
    --cfg=w2 --cfg=w6 --cfg=w7
run RE-002-node115-rayon-collect-joins/harness rayon_collect_joins collects \
    -Csymbol-mangling-version=v0 -Ccodegen-units=4 \
    --cfg=d0 --cfg=d2 --cfg=d3 --cfg=d4 --cfg=d5 --cfg=d9 --cfg=d10 --cfg=d11 --cfg=d12 \
    --cfg=d13 --cfg=d14 --cfg=d15 --cfg=d16 --cfg=d17 --cfg=f1 --cfg=f2 --cfg=f4 \
    --cfg=f5 --cfg=f6 --cfg=f7 --cfg=w3 --cfg=w4 --cfg=w5 --cfg=w6 --cfg=w7
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 run RE-002-rayon-list-complete/probe hl_i3929_tr2_bin lists
run RE-002-node115-rayon-user-rows/harness rayon_user_rows joins \
    -Csymbol-mangling-version=v0 -Ccodegen-units=4 \
    --cfg=d0 --cfg=d1 --cfg=d3 --cfg=d5 --cfg=d6 --cfg=d8 --cfg=d9 --cfg=d11 \
    --cfg=d12 --cfg=d15 --cfg=d16 --cfg=f0 --cfg=f4 --cfg=f5 --cfg=f6 --cfg=heavy \
    --cfg=w0 --cfg=w1 --cfg=w2 --cfg=w3 --cfg=w5 --cfg=w6 --cfg=w7
run RE-002-node115-rayon-user-rows/harness rayon_user_rows folds \
    -Csymbol-mangling-version=v0 -Ccodegen-units=12 \
    --cfg=d0 --cfg=d1 --cfg=d3 --cfg=d6 --cfg=d7 --cfg=d9 --cfg=d10 --cfg=d11 \
    --cfg=d12 --cfg=d13 --cfg=d15 --cfg=d16 --cfg=f0 --cfg=f1 --cfg=f2 --cfg=f3 \
    --cfg=f4 --cfg=f5 --cfg=f6 --cfg=f7 --cfg=g0 --cfg=g1 --cfg=g2 --cfg=heavy \
    --cfg=w0 --cfg=w1 --cfg=w3 --cfg=w4 --cfg=w7
run RE-002-node115-rayon-collect-joins/harness rayon_collect_joins joins48 \
    -Csymbol-mangling-version=v0 -Ccodegen-units=3 \
    --cfg=w0 --cfg=w1
CARGO_TARGET_DIR="$d/target48" run RE-002-node115-rayon-holding-folder/harness rayon_user_rows fold48 -Csave-temps \
    -Csymbol-mangling-version=v0 -Ccodegen-units=3 \
    --cfg=d9 --cfg=d11 --cfg=d12 --cfg=d14 --cfg=d16 --cfg=d17 --cfg=f0 --cfg=f1 \
    --cfg=f3 --cfg=f7 --cfg=g0 --cfg=g1 --cfg=w3
