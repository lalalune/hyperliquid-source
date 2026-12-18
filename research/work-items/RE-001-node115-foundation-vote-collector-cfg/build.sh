set -eu
p=research/work-items/RE-001-node115-alt-vote-maps
export RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --bin "$(basename "$p"/src/bin/*.rs .rs)" --offline --locked -j5 --release --target x86_64-unknown-linux-gnu --target-dir "$1" -- -Csave-temps -Ccodegen-units=16
