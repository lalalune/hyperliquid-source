set -eu
p=research/work-items/RE-002-i3925-rmp-write-sint-4e386d0
t=${1:?empty target directory}
rustc +1.95.0 -V
# Nothing is linked or run: the objects after ThinLTO are compared, so `true` stands in for the Linux linker.
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Clinker=$(command -v true)" cargo +1.95.0 build --release --offline --locked \
  --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --verify "$t/x86_64-unknown-linux-gnu/release/deps"
echo "without the vtable of io::Error (negative control):"
mkdir "$t/plain"
cp -R $p/harness "$t/plain/harness"
sed -i.bak -e "s#\.\./\.\./\.\./\.\./src/#$PWD/src/#" "$t/plain/harness/Cargo.toml"
sed -i.bak -e 's/Box<dyn std::error::Error> { Box::new(e) }/String { e.to_string() }/' "$t/plain/harness/users/src/lib.rs"
CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Clinker=$(command -v true)" cargo +1.95.0 build --release --offline --locked \
  --target x86_64-unknown-linux-gnu --manifest-path "$t/plain/harness/Cargo.toml" --target-dir "$t/plain/t" 2>&1 | tail -1
python3 -B $p/packet.py --sizes "$t/plain/t/x86_64-unknown-linux-gnu/release/deps" 4sint10write_sint
