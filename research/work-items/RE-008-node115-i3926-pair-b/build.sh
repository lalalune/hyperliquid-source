#!/usr/bin/env bash
# Run from the repository root. No Cargo, linker, or execution of probe code.
set -euo pipefail
p=research/work-items/RE-008-node115-i3926-pair-b
base=research/work-items/RE-008-node115-mempool
mkdir -p work/i3926-pair-b
out=$(mktemp -d "$PWD/work/i3926-pair-b/replay.XXXXXXXX")
export TMPDIR="$out" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
cpu=$(python3 -B -c 'import os; print(min(os.sched_getaffinity(0)))')
rust=(taskset -c "$cpu" "${RUSTC:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc}")
"${rust[@]}" -vV > "$out/compiler"
grep -qx 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860' "$out/compiler"
flags=(-Copt-level=3 -Coverflow-checks=yes)
for units in 16 12; do
    mkdir "$out/$units"
    "${rust[@]}" "${flags[@]}" --edition=2024 --crate-type=lib --emit=obj -Adead_code \
        -Ccodegen-units="$units" -Crelocation-model=pie --out-dir "$out/$units" "$base-prune/probe.rs"
done
"${rust[@]}" "${flags[@]}" --edition=2021 --crate-type=rlib --out-dir "$out" "$base-admission/storage.rs"
"${rust[@]}" "${flags[@]}" --edition=2021 --crate-type=lib --emit=obj -Ccodegen-units=1 \
    -Crelocation-model=pie --extern storage="$out/libstorage.rlib" --out-dir "$out" "$base-admission/admit.rs"
LC_ALL=C python3 -B "$p/verify.py" "$out"
