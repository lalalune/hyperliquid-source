#!/usr/bin/env bash
set -euo pipefail
j=$(cd "$(dirname "$0")" && pwd)
d=$(cd "$1" && pwd)
export TMPDIR="$d" CARGO_TARGET_DIR="$d/target" CARGO_NET_OFFLINE=true CARGO_HOME="$d/cargo"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
cd "$d/research/work-items/RE-002-node115-rayon-user-rows/harness"
units=${3:-2}
suffix=
if [ "$units" != 2 ];then suffix="-cgu$units";fi
export stage="$d/$2$suffix${4:+-$4}" model="$d"
mkdir "$stage"
extra=()
if [ "${4:-}" = donor ];then extra=(-Cmetadata=joinpeer43);fi
if [ "${4:-}" = gc ];then export controls=yes;fi
cp "$d/root.rs" src/root.rs
cp "$d/main.rs" src/main.rs
if [[ "$2" == batch* ]];then
    sed -i '/^fn bulk(/,$d' src/main.rs
    cat "$j/$2.rs" >>src/main.rs
elif [ "$2" != baseline ];then
    case "$2" in
        no-bulk-*)
            sed -i '/^    black_box(bulk as/d' src/main.rs
            cat "$j/${2#no-bulk-}.rs" >> src/root.rs
            ;;
        *)
            cat "$j/$2.rs" >> src/root.rs
            ;;
    esac
    sed -i '/^    root::keep();/a\    root::also();' src/main.rs
fi
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc    --offline --locked --release --manifest-path Cargo.toml -p rayon_user_rows -j1 --    -Clinker-flavor=gcc -Clinker="$j/link.sh" -Csymbol-mangling-version=v0 -Ccodegen-units="$units" --cfg=bulk --cfg=join "${extra[@]}"
sha256sum "$stage"/root/*.o "$stage"/ordinary
du -sh "$d"
