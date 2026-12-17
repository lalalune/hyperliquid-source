set -euo pipefail
p=$(dirname "$0")
w=work/serial-user-fault
mkdir -p "$w"
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,src/funding_settlement.rs} src/node115-funding-settlement-user/lib.rs "$p"/{compare.rs,probe.py,../settlement.py}
python3 -B "$p/probe.py" | tee "$w/probe"
grep '^[01] ' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 48
cargo build --locked --offline --manifest-path src/exchange/Cargo.toml 2>"$w/build"
lib=src/exchange/target/debug
rustc --edition 2021 -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$p/compare.rs" -o "$w/compare"
"$w/compare" >"$w/rust"
cmp "$w/target" "$w/rust"
sha256sum "$w"/{target,rust}
for pair in 391419a:391419f 42054b3:42054bb 420563e:4205676 4205754:42057f3 4205aa4:4205ae1 4205d82:4205da8; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --test funding --test funding_settlement 2>"$w/tests"
echo "RE-010 serial fault comparison passed"
