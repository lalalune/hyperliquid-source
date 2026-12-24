#!/bin/sh
# Rebuild the harness and check the packet against #115 and the fresh post-ThinLTO objects.
# The driver uses a zero-C _rjem_* GlobalAlloc shim and no jemalloc library is linked, so the final
# link ignores the unresolved _rjem_* symbols; the binary is never run.
set -eu
p=research/work-items/RE-001-i3925-vaults-mode-order
t=${1:?empty target directory}
rustc +1.95.0 -V
echo "registry packages in Cargo.lock: $(grep -c 'registry+' $p/harness/Cargo.lock || true)"
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all" \
  cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
d=$t/release/deps
python3 -B $p/insdiff.py 'i3925mv5place17' 55983f0 1272 $d -1
python3 -B $p/insdiff.py 'i3925mw5place17' 559c260 1272 $d -1
python3 -B $p/insdiff.py 'i3925mv5place17' 2c3e8b0 1272 $d -1
python3 -B $p/packet.py --packet $p --verify $d
