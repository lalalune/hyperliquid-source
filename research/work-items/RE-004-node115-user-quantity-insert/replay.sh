#!/usr/bin/env bash
# Static #115 comparison. Only the Rust tests here are executed.
set -euo pipefail
p=$(dirname "$0")
shared=research/work-items
base=$shared/RE-004-node115-user-quantity-credit
map=$shared/RE-008-node115-l1map-entry-layouts/l1map.rs
mkdir -p work
out=$(mktemp -d work/credit.XXXXXXXX)
rustc +1.95.0 -Vv
python3 -c 'import sys,capstone,elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$base"/{probe.rs,main.rs,compare.py} "$map" "$shared/RE-004-node115-perp-twap-trigger/census.py"
sed -f "$p/model.sed" "$map" > "$out/map.rs"
sed 's|../RE-008-node115-l1map-entry-layouts/l1map.rs|map.rs|' "$base/probe.rs" > "$out/probe.rs"
cp "$base/main.rs" "$out"
(
    cd "$out"
    sha256sum map.rs probe.rs
    flags=(+1.95.0 --edition=2024 -Coverflow-checks=yes -Copt-level=3)
    rustc "${flags[@]}" --test probe.rs -o tests
    ./tests --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
    for pass in a b control; do
        mkdir "$pass"
        cp main.rs probe.rs map.rs "$pass"
        (
            cd "$pass"
            if [[ $pass = control ]]; then
                sed -i 's/Some(OccupiedEntry::Small { map, idx })/OccupiedEntry::Small { map, idx }/;s/Some(OccupiedEntry::Large(entry.insert_entry(value)))/OccupiedEntry::Large(entry.insert_entry(value))/;s/inserted.unwrap().into_mut()/inserted.into_mut()/' map.rs
            fi
            rustc "${flags[@]}" --crate-type=rlib -Ccodegen-units=256 -Cembed-bitcode=yes probe.rs
            rustc "${flags[@]}" --extern probe=libprobe.rlib -Clto=thin -Csave-temps=yes -Ccodegen-units=3 -Cllvm-args=-threads=2 main.rs
        )
    done
)
python3 -B "$p/census.py" "$out" "$@"
