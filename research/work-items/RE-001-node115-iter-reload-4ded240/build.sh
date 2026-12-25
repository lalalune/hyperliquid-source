set -euo pipefail
out=$1
# Keep the default compilation for the negative extent control.
p=research/work-items/RE-001-node115-owning-iter-2de2350
bash "$p/build.sh" "$out"
target=x86_64-unknown-linux-gnu
deps="$out/$target/release/deps"
alloc=("$deps"/libtikv_jemallocator-*.rlib)
for n in 4 5; do
    mkdir "$out/$n"
    rustc +1.95.0 --edition=2024 --target "$target" -Csymbol-mangling-version=v0 \
        -Coverflow-checks=yes -Copt-level=3 -Ldependency="$deps" --extern tikv_jemallocator="$alloc" \
        -Clto=thin -Csave-temps -Clinker=true -Ccodegen-units=16 \
        -Cllvm-args="-memdep-block-number-limit=$n" --out-dir "$out/$n" "$p/it81.rs"
done
