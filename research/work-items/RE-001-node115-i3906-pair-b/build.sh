#!/usr/bin/env bash
# Run from repository root. Only the compiler's saved ET_REL files are used.
set -euo pipefail
p=research/work-items/RE-001-node115-i3906-pair-b
w=work/i3906-pair-b
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_BUILD_JOBS=1 LC_ALL=C
cpu=$(python3 -B -c 'import os; print(min(os.sched_getaffinity(0)))')
rust=(taskset -c "$cpu" rustc +1.95.0 --edition=2024 -C opt-level=3 -C overflow-checks=yes)
rustc +1.95.0 -vV
echo 'fn main() { std::hint::black_box(driver::force as *const ()); }' > "$w/main.rs"
for run in a b; do
    out=$(mktemp -d "$w/$run.XXXXXX")
    "${rust[@]}" --crate-type=rlib -C codegen-units=16 -C embed-bitcode=yes \
        -C relocation-model=pic "$p/driver.rs" --out-dir "$out"
    "${rust[@]}" -C codegen-units=1 -C save-temps -C lto=thin -C linker=/usr/bin/true \
        --extern "driver=$out/libdriver.rlib" "$w/main.rs" --out-dir "$out"
    printf '%s\n' "$out" > "$w/$run.path"
    echo "completed build $run"
done
