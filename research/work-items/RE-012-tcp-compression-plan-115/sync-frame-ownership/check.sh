set -euo pipefail
c=src/net-utils
rustc +1.95.0 -V
sha256sum "$c/src/tcp.rs" "$c/Cargo.lock"
for opt in '' --release; do
    run=(cargo +1.95.0 test --locked --offline --manifest-path "$c/Cargo.toml" "$opt")
    if [[ -z $opt ]]; then unset 'run[-1]'; fi
    "${run[@]}" --lib frame_ownership
    "${run[@]}" --test transport_integration tcp_compression_policy_and_5byte_frame_codec -- --exact
    "${run[@]}" --test lz4_block_bytes
done
cargo +1.95.0 check --locked --offline --manifest-path "$c/Cargo.toml" --features async-tcp
