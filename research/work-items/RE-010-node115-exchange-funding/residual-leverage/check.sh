set -eu
p=$(dirname "$0")
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,src/funding_settlement.rs,tests/funding_settlement.rs} src/node115-leverage-aggregate/lib.rs
python3 -B "$p/probe.py"
for range in 4203fc2:420401d 44832d6:44832f4 44833c6:44833ff; do
    objdump -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} artifacts/node/115/hl-node
done
cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --test funding_settlement --test funding
