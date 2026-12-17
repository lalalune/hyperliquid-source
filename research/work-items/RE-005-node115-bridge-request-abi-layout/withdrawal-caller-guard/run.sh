set -eu
echo "RE-005 #3917 Linux x86-64 node #115 | bash $0"
p=$(dirname "$0")
r=src/node115-bridge-request-abi
mkdir -p work
uname -sm
rustc -Vv
python3 -V
sha256sum "$r"/{Cargo.toml,Cargo.lock,src/lib.rs,tests/caller.rs}
cargo test --quiet --offline --locked --manifest-path "$r/Cargo.toml"
python3 -Bu "$p/replay.py"
