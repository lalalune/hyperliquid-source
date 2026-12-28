#!/usr/bin/env bash
# RE-001 #3906. Compile the monitor and its lifetime control. No executable link or captured run.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items/RE-001-i3906-foundation
packet=$p-client-monitor
mkdir -p work
root=$(mktemp -d "$PWD/work/monitor-115.XXXXXXXX")
echo "$root"
src=$p-dec24-wave12/harness/base/src
export CARGO_HOME="$root/empty" CARGO_INCREMENTAL=0
mkdir "$CARGO_HOME"
for mode in bound wildcard; do
    out=$root/$mode
    mkdir "$out"
    cp -R "$p-dec24-wave24/harness" "$out/harness"
    h=$out/harness
    d=$h/base/src
    cp "$src"/{file_age,fodname}.rs "$d/"
    tail -n+2 "$src/fu.rs" >>"$d/fu.rs"
    printf '\npub mod file_age;\npub mod fodname;\n' >>"$d/lib.rs"
    sed -i -e '/^pub enum Place {/,/^}/c use crate::fodname::Fod as Place;' \
        -e 's/pub fn start(\&mut self/fn start(\&mut self/' "$d/ren.rs"
    cat "$packet/monitor.rs" >>"$d/ren.rs"
    if [[ $mode == wildcard ]]; then
        sed -i 's/Err(_error) =>/Err(_) =>/' "$d/ren.rs"
    fi
    sed -i -e 's/ren::dispatch as/ren::monitor as/' -e '/Entry::start as/d' "$h/root.rs"
    cargo +1.95.0 rustc --release --locked --offline -j4 --target=x86_64-unknown-linux-gnu \
        --manifest-path "$h/Cargo.toml" --target-dir "$out/target" -- -Csave-temps -Clinker=true
done
python3 -B "$packet/replay.py" --objects "$root" "$@"
