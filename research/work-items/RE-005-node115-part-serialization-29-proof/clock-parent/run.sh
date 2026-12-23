set -eu
c=src/node115-bincode-container-codec
uname -sm
python3 --version
rustc -Vv
cargo -V
sha256sum "$c"/{Cargo.toml,Cargo.lock,src/lib.rs,tests/header_start.rs}
python3 -B "$(dirname "$0")/replay.py"
cargo test --locked --offline --manifest-path "$c/Cargo.toml"
cargo test --locked --offline --release --manifest-path "$c/Cargo.toml"
