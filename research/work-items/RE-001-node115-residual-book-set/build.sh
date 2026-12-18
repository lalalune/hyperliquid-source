set -eu
p=research/work-items/RE-008-fam-a-order-decoders/state
root=$1
mkdir -p "$root/order"
cp -R "$p" "$root/order/state"
p=$root/order/state
sed -i '/^    #\[cfg(feature = "book")\] locus::run(b);$/d' "$p/l/src/lib.rs"
mkdir -p "$root/abi" "$root/first"
abi=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
"${rust[@]}" --crate-type=rlib --out-dir "$root/abi" "$abi"
export CARGO_TARGET_DIR=$PWD/$root/target
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$PWD=/rebuild"
(cd "$p" && cargo +1.95.0 build --lib -p fam_a_decode --offline --release --locked -j 4)
deps=$CARGO_TARGET_DIR/release/deps
libs=("$deps"/libfam_a_decode-*.rlib)
test "${#libs[@]}" = 1
for pass in first repeat; do
    mkdir -p "$root/$pass"
    "${rust[@]}" -Csave-temps -Ccodegen-units=16 -Clto=thin -Csymbol-mangling-version=v0 \
        --emit=link --extern jem_abi="$root/abi/libjem_abi.rlib" --out-dir "$root/$pass" \
        -L dependency="$deps" --extern alt_state_decode="${libs[0]}" \
        --crate-name fam_a_decode_bin research/work-items/RE-001-node115-residual-perp-visitor/probe.rs
done
