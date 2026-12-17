set -eu
packet=$(dirname "$0")
h=research/work-items/RE-011-node115-evm-identity-batch-6/harness
out=work/sol-count
mkdir -p "$out"
cargo +1.95.0 build -j2 --locked --offline --release --manifest-path "$h/Cargo.toml" --target-dir "$out" -p alloy-sol-types --config 'profile.release.lto=false'
deps=$out/release/deps
rustc +1.95.0 --crate-type lib --edition 2021 -O -C overflow-checks=yes --emit=obj -L dependency="$deps" --extern alloy_sol_types="$out/release/liballoy_sol_types.rlib" "$packet/probe.rs" -o "$out/probe.o"
sed "s/PackedSeqToken<'a>, DynSeqToken<W>/DynSeqToken<W>, PackedSeqToken<'a>/" "$packet/probe.rs" > "$out/reversed.rs"
rustc +1.95.0 --crate-type lib --crate-name probe --edition 2021 -O -C overflow-checks=yes --emit=obj -L dependency="$deps" --extern alloy_sol_types="$out/release/liballoy_sol_types.rlib" "$out/reversed.rs" -o "$out/reversed.o"
