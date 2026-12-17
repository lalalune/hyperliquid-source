set -euo pipefail
q=research/work-items/RE-012-node115-peer-response-queue/header-stream
for mode in debug release; do
  flags=()
  opt=0
  if [[ $mode == release ]]; then flags=(--release); opt=3; fi
  cargo build --quiet --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp --target-dir "$1/net" "${flags[@]}"
  cargo build --quiet --offline --locked --manifest-path src/node115-peer-queue/Cargo.toml --target-dir "$1/queue" "${flags[@]}"
  net=$1/net/$mode
  peer=$1/queue/$mode
  tokio=("$net"/deps/libtokio-*.rlib)
  test "${#tokio[@]}" = 1
  rustc --edition=2021 -C opt-level=$opt -C panic=abort "$q/probe.rs" \
    --extern node115_peer_queue="$peer/libnode115_peer_queue.rlib" \
    --extern net_utils="$net/libnet_utils.rlib" --extern tokio="${tokio[0]}" \
    -L dependency="$net/deps" -L dependency="$peer/deps" -o "$1/run-$mode"
  "$1/run-$mode" > "$1/$mode.bin"
done
