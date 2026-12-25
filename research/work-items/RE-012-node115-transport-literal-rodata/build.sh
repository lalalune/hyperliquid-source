set -eu
out=${1:?usage: build.sh OUT}
mkdir -p "$out"
out=$(cd "$out" && pwd)
p=research/work-items
sh $p/RE-012-node115-rpc-frame-read-poll-partial/build.sh "$out/frame" --features connect > "$out/frame.log" 2>&1
sh $p/RE-012-node115-client-write-poll-partial/build.sh "$out/write" --features write,wframe,wconnect > "$out/write.log" 2>&1
sh $p/RE-012-node115-ip-semaphore-constructor/build.sh "$out/semaphore" > "$out/semaphore.log" 2>&1
CARGO_TARGET_DIR="$out/src" RUSTFLAGS="-Csave-temps" cargo +1.95.0 rustc --release --locked --offline \
  --all-features --manifest-path src/net-utils/Cargo.toml > "$out/src.log" 2>&1
for k in frame write semaphore src; do tail -1 "$out/$k.log"; done
