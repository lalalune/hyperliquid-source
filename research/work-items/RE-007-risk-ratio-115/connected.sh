#!/usr/bin/env bash
# Run after run.sh. Build only the licensed local sources and locked offline dependencies.
set -euo pipefail
p=research/work-items/RE-007-risk-ratio-115
w=work/risk-ratio
d="$w/linked"
src="$w/real"
deps="$w/real-deps"
probe=research/work-items/RE-001-node115-overflow-event-identity/probe
mkdir -p "$src" "$d"
export JEMALLOC_SYS_WITH_LG_VADDR=48
CARGO_HOME="$PWD/$deps/home" cargo +1.95.0 build --offline --locked --release -j1 \
    --manifest-path "$probe/Cargo.toml" --target-dir "$deps" \
    --features tikv-jemallocator/stats,tikv-jemallocator/profiling \
    >"$w/connected-build.log" 2>&1 || { tail -40 "$w/connected-build.log"; exit 1; }
dep="$deps/release/deps"
# Change the observer only. Count checks remain in the original test executable.
cp "$p/collector.rs" "$src/"
cp "$(dirname "$0")/events.rs" "$src/"
sed -e 's/use std::panic::Location;/use node115_overflow_event::overflow_event::{overflow_event, Kind};/' \
    -e '/The existing test sink/d' \
    -e 's/book::event(0, Location::caller());/overflow_event(Kind::K0);/' \
    "$p/amounts.rs" >"$src/amounts.rs"
sed -e 's/use book::{Leverage, Position, EVENTS};/use book::{Leverage, Position};\nuse node115_overflow_event::overflow_event::{Kind, Site, last_site, reset};/' \
    -e 's/EVENTS.set(0);/reset();/' \
    -e 's/assert_eq!((cash, EVENTS.get()), (Ntl(end), events));/assert_eq!(cash, Ntl(end));\n            assert_eq!(last_site(Kind::K0), (events != 0).then_some(Site {\n                file: "work\/risk-ratio\/real\/amounts.rs", line: 16\n            }));/' \
    "$p/cases.rs" >"$src/cases.rs"
hash=$(rustc +1.95.0 -Vv | awk '/commit-hash:/{print $2}')
flags=(--remap-path-prefix="$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/$hash"
       --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -Cembed-bitcode=yes
       -Ldependency="$dep" -Ldependency="$d" -Ldependency="$w/rebuild-a" --out-dir "$d")
lock=("$dep"/libparking_lot-*.rlib)
alloc=("$dep"/libtikv_jemallocator-*.rlib)
test "${#lock[@]}" = 1 && test "${#alloc[@]}" = 1 || exit 1
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name node115_overflow_event \
    --extern parking_lot="${lock[0]}" "$src/events.rs"
event=(--extern node115_overflow_event="$d/libnode115_overflow_event.rlib")
rustc +1.95.0 "${flags[@]}" --crate-type=rlib "$src/amounts.rs" "${event[@]}"
build=(rustc +1.95.0 "${flags[@]}" --extern book="$w/rebuild-a/libbook.rlib"
       --extern tikv_jemallocator="${alloc[0]}" --extern rows="$w/rebuild-a/librows.rlib"
       --extern amounts="$d/libamounts.rlib" --extern ntl_share_qtys="$w/rebuild-a/libntl_share_qtys.rlib"
       -Clto=thin -Cllvm-args=-threads=1 -Csave-temps "${event[@]}" "$src/collector.rs")
"${build[@]}"
"${build[@]}" --test --crate-name fixtures
"$d/fixtures" --test-threads=1
python3 -B "$(dirname "$0")/connected.py"
