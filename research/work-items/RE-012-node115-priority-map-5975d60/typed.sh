set -eu
d=$1
p=research/work-items/RE-001-node115-alt-l1map-bulk
mkdir "$d"
cp -r "$p"/{Cargo.toml,Cargo.lock,src} "$d/"
sed -i "s|\.\./\.\./\.\./src/|$PWD/src/|g" "$d/Cargo.toml"
sed -i "s|\.\./\.\./RE-001-|$PWD/research/work-items/RE-001-|g" "$d/src/lib.rs"
sed -i '/^keep_layouts! {/a\    Key => usize;' "$d/src/lib.rs"
cat >>"$d/src/lib.rs" <<'RS'

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Ip(std::net::Ipv4Addr),
}
RS
CARGO_TARGET_DIR="$PWD/$d/target" RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --release --locked --offline --bins -j4
nm -CS "$d"/target/release/deps/*.rcgu.o 2>/dev/null |grep -E ' (T|t) l1map_bulk::from_unique_rows::<.*Key' |head -4
