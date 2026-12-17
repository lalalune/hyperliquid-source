set -euo pipefail
d=$(dirname "$(dirname "$0")")
b=src/node115-base
node=artifacts/node/115/hl-node
echo 'RE-001 #3906 node #115 Linux x86-64'
sha256sum "$node" "$b/Cargo.lock" "$b/tests/collector_calendar.rs"
rustc --version
cargo --version
objdump --version | head -n1
python3 -B "$d/collector-json/check.py" | diff - "$d/collector-json/offline.log"
grep -E '^0x(50e8a35|4fcd8b0|57a6f23|57a6f34|57a6f5b)|^equal bytes' "$d/collector-json/offline.log"
readelf -wf "$node" | grep ' FDE .*pc=00000000015027d0..00000000015028e1'
objdump -d -Mintel --start-address=0x15027d0 --stop-address=0x15028e1 "$node" | sed 's/ *<.*//;s/[[:space:]]*$//'
rustfmt --edition 2024 --check "$b/tests/collector_calendar.rs"
for profile in debug release; do
    opts=()
    if [[ $profile == release ]]; then opts+=(--release); fi
    echo "$profile"
    cargo test --offline --locked --manifest-path "$b/Cargo.toml" "${opts[@]}" \
        --test collector_calendar --test time_conversions -- --nocapture --test-threads=1 |
        sed 's/; finished in .*//; /^$/d'
done
