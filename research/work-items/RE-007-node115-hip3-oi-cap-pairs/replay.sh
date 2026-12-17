#!/bin/sh
# RE-007-node115-hip3-oi-cap-pairs: static checks, then base / red / fixed
# Rust runs. Run from the repository root. Only independently built Rust runs.
set -eu
base=fdc5f7f63d9a9556c106652c6bf5a99eb8df04b8
packet=research/work-items/RE-007-node115-hip3-oi-cap-pairs
sha256sum artifacts/node/115/hl-node
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh"; then
    echo 'digest control not detected'; exit 1
fi
mkdir -p work
tmp=$(mktemp -d work/oi-cap-pairs.XXXXXX)
mkdir "$tmp/base"
git archive "$base" src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
    | tar xf - -C "$tmp/base"
cp -r "$tmp/base" "$tmp/red"
cp src/dex-registry/tests/integration.rs "$tmp/red/src/dex-registry/tests/"
cp -r "$tmp/red" "$tmp/fixed"
cp src/dex-registry/src/schema.rs "$tmp/fixed/src/dex-registry/src/"
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
for dir in base red fixed; do
    echo "== $dir"
    if (cd "$tmp/$dir" && CARGO_TARGET_DIR=../target-$dir cargo test --offline \
            --locked -q --manifest-path src/dex-registry/Cargo.toml 2>&1); then
        echo "$dir: cargo test passed"
    else
        echo "$dir: cargo test FAILED"
    fi
done
