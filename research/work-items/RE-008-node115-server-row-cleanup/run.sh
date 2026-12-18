set -eu
packet=$PWD/research/work-items/RE-008-node115-server-row-cleanup
mkdir -p work/rows-ownership
deps=$PWD/work/link-deps/release/deps
cargo +1.95.0 build --release --locked --offline --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml -j 5 --target-dir work/link-deps
cd work/rows-ownership
for i in 1 2 3; do
 src=$packet/rows.rs
 if [ "$i" = 3 ]; then sed '/^    Other,/d' "$packet/rows.rs" >binary.rs; src=binary.rs; fi
 rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie --crate-name=row_drop --emit=obj -Csave-temps -Clto=thin -Ccodegen-units=1 --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) -Ldependency=$deps --out-dir "out$i" "$src"
 nm -S out$i/row_drop.row_drop.*.o | grep 'drop_in_place.*Rows'
done
python3 -B "$packet/check.py"
