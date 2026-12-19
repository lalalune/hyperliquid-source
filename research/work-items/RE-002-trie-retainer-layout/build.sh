#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
base=work/retainer-115/${1:?fresh run}
test ! -e "$base"
export CARGO_TARGET_DIR="$PWD/$base/target" RUSTFLAGS="-C save-temps"
for mode in default std hashbrown old primitive rand; do
    d=$base/$mode
    mkdir -p "$d/objects"
    cp -R "$p"/{Cargo.toml,Cargo.lock,src} "$d"
    features=alloy-trie/default
    case $mode in
        std) features=alloy-trie/std ;;
        hashbrown) features=alloy-primitives/map-hashbrown ;;
        old)
            sed -i 's/=0.9.5/=0.9.4/' "$d/Cargo.toml"
            cp "$p/trie.lock" "$d/Cargo.lock" ;;
        primitive|rand)
            sed -i 's/=1.6.1/=1.5.2/' "$d/Cargo.toml"
            cp "$p/primitive.lock" "$d/Cargo.lock"
            if [[ $mode == rand ]]; then features+=,alloy-primitives/rand; fi ;;
    esac
    cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --locked --offline --release -j5 --features "$features"
    release=$CARGO_TARGET_DIR/release
    key=$(find "$release/deps" -samefile "$release/trie_drop" -name 'trie_drop-*')
    cp "$key".trie_drop*.rcgu.o "$d/objects/"
done
