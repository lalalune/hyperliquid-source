set -eu
p=$(dirname "$0")
s=src/node115-bridge-request-abi
w=work/bridge-invalidation
mkdir -p "$w"
rustc -Vv
python3 -V
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,src/lib.rs,src/invalidation.rs,tests/invalidation.rs}
for opt in 0 3; do
  rustc --edition 2021 -C opt-level=$opt --crate-name node115_bridge_request_abi --crate-type rlib "$s/src/lib.rs" -o "$w/libabi.rlib"
  rustc --edition 2021 -C opt-level=$opt --extern node115_bridge_request_abi="$w/libabi.rlib" "$p/probe.rs" -o "$w/probe$opt"
done
python3 -B "$p/replay.py" "$w/probe0" "$w/probe3"
for flags in '' --release; do
  cargo test --quiet --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w/target" $flags
done
