#!/usr/bin/env bash
# RE-001 #3906. Reuse the monitor probe and change one expression at a time.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items/RE-001-i3906-foundation
src=$p-dec24-wave12/harness/base/src
mkdir -p work
root=$(mktemp -d "$PWD/work/watch-scan.XXXXXXXX")
echo "$root"
objects=$(realpath -m "${1:?supply an empty output directory}")
mkdir "$objects"
export CARGO_HOME="$objects/empty" CARGO_INCREMENTAL=0
for mode in borrow destructure scaled; do
    h=$root/$mode/harness
    mkdir -p "$root/$mode"
    cp -R "$p-dec24-wave24/harness" "$h"
    d=$h/base/src
    cp "$src"/{file_age,fodname}.rs "$d/"
    tail -n+2 "$src/fu.rs" >>"$d/fu.rs"
    printf '\npub mod file_age;\npub mod fodname;\n' >>"$d/lib.rs"
    sed -i -e '/^pub enum Place {/,/^}/c use crate::fodname::Fod as Place;' \
        -e 's/pub fn start(\&mut self/fn start(\&mut self/' "$d/ren.rs"
    sed -e 's/elapsed(started: NaiveDateTime)/elapsed(started: \&NaiveDateTime)/' \
        -e 's/utc_now() - started/utc_now() - *started/' \
        -e 's/elapsed(cmd.started)/elapsed(\&cmd.started)/g' \
        "$p-client-monitor/monitor.rs" >>"$d/ren.rs"
    if [[ $mode != borrow ]]; then
        sed -i -e 's/for w in (cmd.hook)/for Watched { place, max_age_secs: mut limit } in (cmd.hook)/' \
            -e '/let mut limit = w.max_age_secs;/d' -e 's/match w.place.age()/match place.age()/' "$d/ren.rs"
    fi
    if [[ $mode == scaled ]]; then
        sed -i '/^                if !cmd.stopped {$/,/^                }$/c\                limit = watch_limit(limit, cmd.restarts, cmd.stopped);' "$d/ren.rs"
        sed -n '/^fn watch_limit(/,/^}/p' src/node115-base/src/client_monitor.rs >>"$d/ren.rs"
    fi
    sed -i -e 's/ren::dispatch as/ren::monitor as/' -e '/Entry::start as/d' "$h/root.rs"
    cargo +1.95.0 rustc --release --locked --offline -j4 --target=x86_64-unknown-linux-gnu \
        --manifest-path "$h/Cargo.toml" --target-dir "$objects/$mode" -- -Csave-temps -Clinker=true
done
