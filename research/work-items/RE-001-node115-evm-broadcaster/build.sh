set -eu
here=$(dirname "$0")
items=research/work-items
probe=$items/RE-005-i3912-action-wire-ownership-evm-newtype/probe
dst=work/broadcaster12/$1
test ! -e "$dst"
mkdir -p "$dst/src"
# Reuse the existing locked probe. Only its relative local path changes.
sed "s|../../RE-011-alt-evm-decoders|$PWD/$items/RE-011-alt-evm-decoders|" "$probe/Cargo.toml" > "$dst/Cargo.toml"
cp "$probe/Cargo.lock" "$dst/"
cp "$probe/src/main.rs" "$dst/src/"
{
    echo 'mod account {'
    sed -n '4s/MapAccess, //;4,5p;7p;10,12p;24,81p' "$items/RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs"
    echo '}'
    cat "$here/reader.rs"
} > "$dst/src/lib.rs"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "$dst/Cargo.toml"
cargo +1.95.0 test --lib --locked --offline -j2 --manifest-path "$dst/Cargo.toml"
