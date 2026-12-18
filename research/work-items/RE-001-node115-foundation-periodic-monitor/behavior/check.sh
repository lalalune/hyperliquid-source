#!/usr/bin/env bash
# Run from the repository root. Only the independent Rust driver runs.
set -eu
p=research/work-items/RE-001-node115-foundation-periodic-monitor/behavior
w=$(mktemp -d "$PWD/work/periodic-behavior-XXXXXX")
echo 'RE-001 #3906, Linux x86-64 #115'
echo "bash $p/check.sh"
rustc +1.95.0 -Vv
python3 --version
sha256sum src/node115-base/src/{production,scheduled}.rs
for level in 0 3; do
    flags=(--edition=2024 -Copt-level="$level" -Coverflow-checks=yes)
    rustc +1.95.0 "${flags[@]}" "$p/driver.rs" -o "$w/native"
    rustc +1.95.0 "${flags[@]}" --cfg spawn_failure -C link-arg=-Wl,--wrap=pthread_create \
        "$p/driver.rs" -o "$w/eagain"
    "$w/native" - P PP RP RRP PRP PPRRP RPRPP X PX C RC RX PRX D PD > "$w/o$level"
    "$w/eagain" S >> "$w/o$level"
    cmp "$p/native.log" "$w/o$level"
    echo "opt-level $level agrees with native.log"
done
python3 -B "$p/verify.py" "$w/o0" "$w/o3"
python3 -B -m unittest -v tests/test_foundation_periodic_behavior_115.py
