set -eu
q=$(dirname "$0")
d=$1/deps/release/deps
args=()
for name in node115_checkpoint_discovery anyhow tikv_jemallocator; do
    args+=(--extern "$name=$(ls "$d"/lib$name-*.rlib)")
done
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps \
    -L dependency="$d" "${args[@]}" "$q/main.rs" --out-dir "$2"
