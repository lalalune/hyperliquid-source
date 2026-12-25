set -eu
p=research/work-items/RE-001-i3925-vaults-share-split-match
t=${1:?empty target directory}
rustc +1.95.0 -V
# Nothing is linked or run: the objects after ThinLTO are compared, so `true` stands in for the Linux linker.
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Clinker=$(command -v true)" cargo +1.95.0 build --release --offline --locked \
  --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --verify "$t/x86_64-unknown-linux-gnu/release/deps"
