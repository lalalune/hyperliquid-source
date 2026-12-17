set -eu
p=$(dirname "$0")
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,src/begin_block.rs,src/funding_settlement.rs,tests/funding.rs}
python3 -B "$p/probe.py"
for pair in 2bdfe60:2bdfed3 2bdff80:2bdffaf 44833fd:4483401; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --test funding --test funding_settlement 2>work/dex-interruption-build.log
