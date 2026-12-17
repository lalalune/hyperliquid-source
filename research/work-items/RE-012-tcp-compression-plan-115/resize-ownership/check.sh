set -euo pipefail
d=$(dirname "$0")
q=$(dirname "$d")
c=src/node115-tcp-compression-plan
w=$(mktemp -d work/mt-resize.XXXXXXXX)
rustc +1.95.0 -V
python3 -V
readelf --version | head -1
sha256sum "$c/src/lib.rs" "$c/Cargo.lock"
for opt in '' --release; do
    cargo +1.95.0 test --locked --offline --manifest-path "$c/Cargo.toml" $opt
done
cargo +1.95.0 clippy --all-targets --offline --locked --manifest-path "$c/Cargo.toml" -- -D warnings
rustfmt +1.95.0 --edition 2024 --check "$c/src/lib.rs" "$c/tests/resize.rs"
sed 's/if selected < self.allocation_bytes/if selected <= self.allocation_bytes/' "$c/src/lib.rs" >"$w/lib.rs"
lib=$w/libnode115_tcp_compression_plan.rlib
rustc +1.95.0 --edition=2024 --crate-type rlib --crate-name node115_tcp_compression_plan "$w/lib.rs" -o "$lib"
rustc +1.95.0 --test --edition=2024 "$c/tests/resize.rs" --extern node115_tcp_compression_plan="$lib" -o "$w/resize"
status=0
"$w/resize" --test-threads=1 >"$w/control" 2>&1 || status=$?
cat "$w/control"
test "$status" = 101
grep -q 'strict_shrink_transfers_the_selected_buffer ... FAILED' "$w/control"
bash "$q/report-before-frame/order-control.sh"
python3 -B "$q/qualify.py" --out "$w/replay"
