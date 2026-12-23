#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
p=research/work-items/RE-004-node115-spot-removal-signal
base=research/work-items/RE-004-node115-spot
removal="$base-trigger-removal"
signal="$base-signal-views"
out=$(mktemp -d work/spot-cleanup.XXXXXXXX)
h="$out/model/harness"
mkdir "$out/model"
cp -R "$base-twap-compiled/harness" "$out/model/"
sed -i 's/edition = "2021"/edition = "2024"/' "$h/Cargo.toml"
patch -s --batch -F0 -d "$h" -p1 <"$base-twap-placement/views.patch"
patch -s --batch -F0 "$h/src/lib.rs" <"$signal/local.patch"
sed '/^#\[cfg(test)\]/,$d; 1,3d' "$base-signal/harness/l1/src/lib.rs" >"$out/from.rs"
patch -s --batch -F0 -o "$out/signal.rs" "$out/from.rs" <"$signal/signal.patch"
cp src/node115-base/src/l1_map.rs "$h/src/l1_map.rs"
patch -s --batch -F0 "$h/src/l1_map.rs" <"$removal/map.patch"
python3 -B "$p/assemble.py" "$h" "$out/signal.rs"
units=256
if [[ ${1:-} == --trees ]]; then
    units=6
    sweep="$base-sweep"
    patch -s --batch -F0 "$h/src/l1_map.rs" <"$sweep/iter.patch"
    cat "$sweep-trees/keys.rs" >>"$h/src/l1_map.rs"
    sed -i 's/^pub fn signal(/fn signal(/; /black_box(signal as/i\    black_box(sweep as *const ());' "$h/src/lib.rs"
    cat "$sweep/sweep.rs" >>"$h/src/lib.rs"
    sed -i 's/store.iter().map(move |(\&id, _)|/store.keys().map(move |\&id|/g
/black_box(sweep as/i\    black_box(Accounts::<Running>::entry_ref as *const ());
' "$h/src/lib.rs"
    test "$(grep -c 'store.keys()' "$h/src/lib.rs")" = 2
fi
python3 -B "$packet/compose.py" "$h"
if [[ $units == 6 ]]; then
    sed -i '
        s/state.triggers.entry_ref(user)/entry_ref(\&mut state.triggers, user)/
        s/impl<K: Ord, V> l1_map::OccupiedEntry<.* {/impl l1_map::OccupiedEntry<\x27_, Address, L1Map<u64, Trigger>> {/
        s/fn erase(self) -> V/fn erase(self) -> L1Map<u64, Trigger>/
        s/self.remove_entry().1/remove_entry(self).1/
        /black_box(sweep as/i\    black_box(remove_entry as *const ());\
    reserve_layouts();
    ' "$h/src/lib.rs"
    cat "$packet/lookup.rs" >>"$h/src/l1_map.rs"
    cat "$packet/entry.rs" >>"$h/src/lib.rs"
fi
dep=research/work-items/RE-012-info-error-cleanup-115
rustc +1.95.0 -Vv
python3 -c 'import platform, capstone, elftools; print(platform.python_version(), capstone.__version__, elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$dep"/{Cargo.toml,Cargo.lock,census.py} "$p"/{assemble.py,cases.rs} "$base-signal/compare.py" "$removal/census.py" research/work-items/{RE-005-node115-error-drop-glue/candidate/src/tags.rs,RE-010-i3919-exchange-flush-records/probe/exch/src/lib.rs}
(cd "$h" && sha256sum src/{lib,l1_map}.rs probe/main.rs)
RUSTFLAGS="-Csave-temps -Awarnings" cargo +1.95.0 build -q --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$dep/Cargo.toml" --target-dir "$out/deps"
d="$out/deps/x86_64-unknown-linux-gnu/release/deps"
flags=(+1.95.0 -Awarnings -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" -Cllvm-args=-threads=2 --edition=2024 -L "dependency=$d" -L "dependency=$out/deps/release/deps" --remap-path-prefix="$out"=spot)
for lib in anyhow bytes serde_json rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
link_flags=()
if [[ $units == 6 ]]; then
    link_flags+=(-Cllvm-args=-hot-callsite-rel-freq=250)
fi
for pass in a b; do
    dst="$out/$pass"
    mkdir "$dst"
    rustc "${flags[@]}" --crate-name twap_views -Cembed-bitcode=yes --crate-type=rlib "$h/src/lib.rs" --out-dir "$dst"
    rustc "${flags[@]}" --extern twap_views="$dst/libtwap_views.rlib" "${link_flags[@]}" --crate-name view_probe -Clto=thin -Csave-temps "$h/probe/main.rs" --out-dir "$dst"
done
for obj in "$out/a"/view_probe.twap_views*rcgu.o.rcgu.o; do
    cmp "$obj" "$out/b/${obj##*/}"
done
echo 'Two identical twap_views object sets'
sed -n '/^mod tests {/,$p' "$signal/fixtures.rs" | sed 's/#\[no_mangle\]/#[unsafe(no_mangle)]/; /fn both_views()/,$d' >"$out/context.rs"
sed -i '$d' "$out/context.rs"
cat "$out/context.rs" >>"$h/src/lib.rs"
sed 's/Event::Many(all)/Event::Many(Many(all.into_iter().map(std::mem::ManuallyDrop::new).collect()))/;s/Event::Many(Vec::new())/Event::Many(Many(Vec::new()))/' "$p/cases.rs" >>"$h/src/lib.rs"
cat "$packet/misses.rs" >>"$h/src/lib.rs"
if [[ $units == 6 ]]; then
    # Make the ring fields visible to the test module after both object builds.
    sed -i 's/pub struct Item(\[u8; 20\], Vec<u64>);/pub struct Item(pub [u8; 20], pub Vec<u64>);/' "$h/src/lib.rs"
    cat "$sweep/tests.rs" "$packet/trees.rs" >>"$h/src/lib.rs"
fi
echo '}' >>"$h/src/lib.rs"
rustc "${flags[@]}" --test "$h/src/lib.rs" -o "$out/tests"
"$out/tests" tests:: --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
python3 -B "$packet/compare.py" "$out/a" "$@"
