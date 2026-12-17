#!/usr/bin/env bash
# Run from the repository root. Compile the harnesses without running them.
set -eu
p=research/work-items/RE-008-staking-byte-sequences
export CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for variant in baseline corrected repeat; do
    out=$(mktemp -d "$PWD/work/diagnostics-XXXXXXXX")
    mkdir "$out/v" "$out/g"
    cp -R research/work-items/RE-008-alt-vote-trackers/harness "$out/v/"
    cp -R research/work-items/RE-008-alt-global-votes/harness "$out/g/"
    flags=()
    if [ "$variant" = baseline ]; then
        flags=(--baseline)
    else
        patch --fuzz=0 -d "$out" -p1 < "$p/diagnostics.patch"
    fi
    for k in v g; do
        (cd "$out/$k/harness" && CARGO_TARGET_DIR="$out/$k/build" cargo +1.95.0 build --release --offline --locked)
    done
    python3 -B "$p/chains.py" "$out/v/build/release/deps" "$out/g/build/release/deps" "${flags[@]}"
done
