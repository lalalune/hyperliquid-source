set -eu
p=research/work-items/RE-002-node115-elf-json-struct-readers
out=$1
mkdir "$out"
cp -r "$p"/{Cargo.toml,Cargo.lock,src} "$out/"
sed -i -e "s|\.\./\.\./\.\./src/|$PWD/src/|g" -e "s|\.\./RE-002|$PWD/research/work-items/RE-002|" "$out/Cargo.toml"
cat "$(dirname "$0")/pair.rs" >> "$out/src/first.rs"
sed -i "/structs::all();/a\    black_box(structs::m_priority as *const ()); black_box(structs::second as *const ());" "$out/src/main.rs"
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet -j5 --target-dir "$out/target" -- -Csave-temps -Clinker=true
