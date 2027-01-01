#!/usr/bin/env bash
# Reuse the two locked dependencies built by build.sh.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
root=$1
p=research/work-items/RE-001-node115-foundation-blocking-handoff
CARGO_TARGET_DIR="$root/anylib" cargo +1.95.0 build --release --locked --offline -j4 \
    --manifest-path research/work-items/RE-001-node115-foundation-time-errors/Cargo.toml -p anyhow
d=$root/tokio/release/deps
j=$root/alloc/release/deps
a=$root/anylib/release/deps
for units in 4 1; do
    dir=$root/result$units
    mkdir -p "$dir"
    sed -e 's/Option<Box<String>>/anyhow::Result<()>/g' \
        -e 's/^    None$/    Ok(())/' \
        -e 's/Some(Box::new(format!("{name}: {result}")))/Err(anyhow::anyhow!("{}: {result}", *name))/' \
        "$root/combined/replay.rs" >"$dir/replay.rs"
    export REPLAY_ROOT="$PWD"
    flags=(-L "dependency=$a" --extern "anyhow=$(echo "$a"/libanyhow-*.rlib)"
           --edition=2024 -C opt-level=3 -C codegen-units="$units" -C overflow-checks=yes
           -C save-temps --out-dir "$dir" -L "dependency=$d" -L "dependency=$j")
    rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
        -C relocation-model=pic --extern "tokio=$(echo "$d"/libtokio-*.rlib)" "$dir/replay.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
        --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --extern "blocking=$dir/libblocking.rlib" "$p/driver.rs"
done
