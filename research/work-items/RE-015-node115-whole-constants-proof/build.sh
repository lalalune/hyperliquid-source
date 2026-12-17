set -e
cargo +1.95.0 build --offline --locked -j2 --release --manifest-path src/global-constants/Cargo.toml --target-dir work/whole115-build
rustc +1.95.0 --edition=2021 -O -Ccodegen-units=1 -L dependency=work/whole115-build/release/deps --extern global_constants=work/whole115-build/release/libglobal_constants.rlib --emit=obj=work/whole115-ck.o,link=work/whole115-ck research/work-items/RE-015-node115-whole-constants-proof/checkpoint.rs
