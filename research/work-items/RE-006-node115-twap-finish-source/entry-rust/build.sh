set -eu
p=$(dirname "$0")
mkdir -p "$1/src"
cp "$p"/{main,tree}.rs "$p"/../tree-promotion/Cargo.{toml,lock} "$1/src"
for d in a b; do
    cargo rustc --manifest-path "$1/src/Cargo.toml" --offline --locked --release \
        --target-dir "$1/$d" -j4 --bin promote -- -Csave-temps
done
