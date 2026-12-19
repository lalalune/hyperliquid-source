#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work directory}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ && ! -e "$out" ]]
here=$(dirname "$0")
base=research/work-items/RE-001-i3912-payload-clones/probe
mkdir -p "$out/a"
cp -R "$base" "$out/a/"
probe="$out/a/probe"
export CARGO_TARGET_DIR="$PWD/$out/target" CARGO_BUILD_JOBS=2 RUSTFLAGS=-Csave-temps
for mode in derived direct explicit; do
    f="$probe/src/action.rs"
    cp "$base/src/action.rs" "$f"
    if [[ $mode != derived ]]; then
        sed -i '/^#\[derive(Clone)\]$/{N;/pub struct OrderAction {/s/^.*\n//;P;D;}' "$f"
        cat "$here/clone.rs" >> "$f"
    fi
    if [[ $mode == direct ]]; then
        sed -i '/let builder = self.builder.as_ref()/,/^        });/c\        let builder = self.builder.clone();' "$f"
    fi
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$probe/Cargo.toml" --bin payload_clones_probe
    mkdir "$out/$mode"
    cp "$out"/target/release/deps/payload_clones_probe-*.payload_clones*.rcgu.o "$out/$mode/"
done
