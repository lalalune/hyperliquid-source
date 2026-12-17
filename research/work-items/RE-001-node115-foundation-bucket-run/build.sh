#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-bucket-run
root=$1
d=$2
h=$3
for variant in standard single; do
    out="$root/$variant"
    mkdir -p "$out"
    echo 'fn main(){ probe::retain(); }' > "$out/driver.rs"
    flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
           -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out" -L "dependency=$h")
    lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
    if [[ $variant == single ]]; then
        flags+=(--cfg single -C llvm-args=-inline-threshold=350)
    fi
    rustc +1.95.0 --crate-name guardenv "${lib[@]}" "${flags[@]}" \
        --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
        --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" "$p/guardenv.rs"
    rustc +1.95.0 --crate-name probe "${lib[@]}" "${flags[@]}" \
        --extern "guardenv=$out/libguardenv.rlib" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/probe.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
        --extern "probe=$out/libprobe.rlib" "$out/driver.rs"
done
