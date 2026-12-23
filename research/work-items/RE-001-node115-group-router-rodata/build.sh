set -eu
out="$(realpath -m "$1")/group"
p=research/work-items/RE-010-node115-dispatch-low-group-router
(cd "$p"; CARGO_TARGET_DIR="$out" CARGO_HOME="$out/home" cargo +1.95.0 rustc --release --offline --locked -j 4 -- -Csave-temps -Clink-arg=-Wl,--emit-relocs)
d="$out/x86_64-unknown-linux-gnu/release/deps"
mkdir -p "$d"
for obj in "$out"/release/deps/groups-*.groups.*.rcgu.o; do cp "$obj" "$d/${obj##*/}.rcgu.o"; done
