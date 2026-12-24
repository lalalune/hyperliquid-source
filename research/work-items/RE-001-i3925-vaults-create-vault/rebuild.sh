#!/bin/sh
# Rebuild the harness and check the packet against #115 and the fresh post-ThinLTO objects.
# The driver uses a zero-C _rjem_* GlobalAlloc shim and no jemalloc library is linked, so the final
# link ignores the unresolved _rjem_* symbols; the binary is never run.
set -eu
p=research/work-items/RE-001-i3925-vaults-create-vault
t=${1:?empty target directory}
rustc +1.95.0 -V
echo "registry packages in Cargo.lock: $(grep -c 'registry+' $p/harness/Cargo.lock || true)"
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all" \
  cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
d=$t/release/deps
python3 -B $p/insdiff.py 'i3925cv.*State12create_vault17' 2bdd3b0 1794 $d -1
python3 -B $p/insdiff.py 'i3925cw.*State12create_vault17' 54a45a0 1794 $d -1
python3 -B $p/insdiff.py 'i3925cv.*State12create_vault17' 54a4cb0 1794 $d -1
python3 -B $p/insdiff.py 'i3925cv.*5State4with17' 2c3c800 891 $d -1
python3 -B $p/packet.py --packet $p --verify $d
