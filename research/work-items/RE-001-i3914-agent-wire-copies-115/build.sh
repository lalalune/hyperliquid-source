#!/usr/bin/env bash
# RE-001 #3914. Keep the separate 2, 3, 8 and 16 CGU specializations before linking.
set -euo pipefail
d=$(realpath "$1")
cd "$(dirname "$0")/../../.."
export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh --cap-lints allow --remap-path-prefix=$HOME=~"
export CARGO_INCREMENTAL=0
for tag in main borrowed extra ex8; do
    case $tag in
        main) src=RE-010-node115-main-agent-serialize-identity ;;
        borrowed) src=RE-010-node115-agent-serialize-borrowed-identity ;;
        extra|ex8) src=RE-001-node115-l1shared-low-extra-agent-map ;;
    esac
    export KEEP="$d/$tag.objects" CARGO_TARGET_DIR="$d/$tag-target"
    mkdir "$KEEP"
    flags=()
    if [[ $tag == ex8 ]]; then
        flags+=(--config profile.release.package.hl_l1s_maser_l1.codegen-units=8)
    fi
    cargo +1.95.0 "${flags[@]}" --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' build \
        --manifest-path "research/work-items/$src/harness/Cargo.toml" --target x86_64-unknown-linux-gnu \
        --locked --offline --release -j3
done
