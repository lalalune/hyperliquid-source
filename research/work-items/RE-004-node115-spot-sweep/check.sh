#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-004-node115-spot
combined="$base-removal-signal"
signal="$base-signal-views"
out=$(mktemp -d work/sweep.XXXXXXXX)
h="$out/model/harness"
mkdir "$out/model"
cp -R "$base-twap-compiled/harness" "$out/model/"
sed -i 's/edition = "2021"/edition = "2024"/' "$h/Cargo.toml"
patch -s --batch -F0 -d "$h" -p1 <"$base-twap-placement/views.patch"
patch -s --batch -F0 "$h/src/lib.rs" <"$signal/local.patch"
sed '/^#\[cfg(test)\]/,$d; 1,3d' "$base-signal/harness/l1/src/lib.rs" >"$out/from.rs"
patch -s --batch -F0 -o "$out/signal.rs" "$out/from.rs" <"$signal/signal.patch"
cp src/node115-base/src/l1_map.rs "$h/src/l1_map.rs"
patch -s --batch -F0 "$h/src/l1_map.rs" <"$base-trigger-removal/map.patch"
python3 -B "$combined/assemble.py" "$h" "$out/signal.rs"
patch -s --batch -F0 "$h/src/l1_map.rs" <"$p/iter.patch"
sed -i 's/^pub fn signal(/fn signal(/; /black_box(signal as/i\    black_box(sweep as *const ());' "$h/src/lib.rs"
cat "$p/sweep.rs" >>"$h/src/lib.rs"
sha256sum artifacts/node/115/hl-node "$combined"/{assemble.py,event.rs} "$base-trigger-removal"/census.py "$signal/join.py"
(cd "$h" && sha256sum Cargo.{toml,lock} src/{lib,l1_map}.rs probe/main.rs)
rustc +1.95.0 -Vv
python3 -c 'import platform, capstone, elftools; print(platform.python_version(), capstone.__version__, elftools.__version__)'
export RUSTFLAGS="-Csave-temps -Awarnings"
args=(--offline --locked -j4 -q --release --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml")
for pass in a b; do
    dst="$out/$pass"
    cargo +1.95.0 build "${args[@]}" --target-dir "$dst"
done
for pass in a b; do
    deps="$out/$pass/x86_64-unknown-linux-gnu/release/deps"
    if [[ $pass == a ]]; then
        python3 -B "$p/census.py" "$deps" "$@"
    else
        python3 -B "$p/census.py" "$deps"
    fi
done
for obj in "$out/a/x86_64-unknown-linux-gnu/release/deps"/view_probe*twap_views*rcgu.o.rcgu.o; do
    cmp "$obj" "$deps/${obj##*/}"
done
echo 'Two identical twap_views object sets'
sed -n '/^mod tests {/,$p' "$signal/fixtures.rs" | sed 's/#\[no_mangle\]/#[unsafe(no_mangle)]/; /fn both_views()/,$d' >"$out/context.rs"
sed -i '$d' "$out/context.rs"
cat "$out/context.rs" "$combined/cases.rs" "$p/tests.rs" >>"$h/src/lib.rs"
echo '}' >>"$h/src/lib.rs"
cargo +1.95.0 test "${args[@]}" --lib --target-dir "$out/b" -- tests:: --test-threads=1
echo 'Sweep checks complete'
