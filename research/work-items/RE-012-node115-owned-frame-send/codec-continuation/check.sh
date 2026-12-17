set -eu
rustc +1.95.0 -V
sha256sum src/net-utils/{src/tcp.rs,tests/tcp_selected_send.rs,Cargo.lock} src/node115-owned-frame-send/lib.rs
for opt in '' --release; do
    cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml $opt --features async-tcp --test tcp_selected_send --test tcp_polls --test lz4_block_bytes
done
bash "$(dirname "$0")/../pending-body/check.sh"
bash "$(dirname "$0")/../pending-body/control.sh"
