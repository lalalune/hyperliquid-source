#!/bin/bash
set -euo pipefail
p=research/work-items/RE-012-node115-i3911-a
mkdir -p work
tmp=$(mktemp -d work/i3911-a.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name node115_tcp_frame_plan src/node115-tcp-frame-plan/lib.rs --out-dir "$tmp"
plan="node115_tcp_frame_plan=$tmp/libnode115_tcp_frame_plan.rlib"
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name node115_owned_tcp_receive src/node115-owned-tcp-receive/src/lib.rs --extern "$plan" --out-dir "$tmp"
rustc +1.95.0 --edition=2024 "$p/check.rs" -L "$tmp" --extern "$plan" --extern "node115_owned_tcp_receive=$tmp/libnode115_owned_tcp_receive.rlib" -o "$tmp/check"
cp "$p/check.rs" "$tmp/check.rs"
sed 's/if !self.armed {/if !self.armed || self.rx.chunk_filled() > 0 {/' "$p/body.rs" > "$tmp/body.rs"
rustc +1.95.0 --edition=2024 "$tmp/check.rs" -L "$tmp" --extern "$plan" --extern "node115_owned_tcp_receive=$tmp/libnode115_owned_tcp_receive.rlib" -o "$tmp/mutant"
python3 -B "$p/replay.py" "$tmp/check" "$tmp/mutant" | tee "$tmp/log"
diff -u "$p/offline.log" "$tmp/log"
