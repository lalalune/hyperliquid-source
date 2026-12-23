set -euo pipefail
root=$1
flags=(+1.95.0 --edition=2024 -O -Coverflow-checks=yes -Cembed-bitcode=yes
       -Ccodegen-units=1 -Crelocation-model=pie)
libs=()
for pair in b3:blake3 common:anyhow common:tikv_jemallocator meta:serde_json meta:serde meta:node_artifacts; do
    d="$root/${pair%:*}/release/deps"
    lib=${pair#*:}
    paths=("$d"/lib"$lib"-*.rlib)
    test "${#paths[@]}" = 1
    libs+=(-L dependency="$d" --extern "$lib=${paths[0]}")
done
rustc "${flags[@]}" --crate-type=rlib "${libs[@]:0:4}" digest.rs
libs+=(--extern digest=libdigest.rlib)
rustc "${flags[@]}" -Clto=thin --crate-type=staticlib -Csave-temps -Cllvm-args=-threads=1 "${libs[@]}" resolve.rs
if [ "$2" = test ]; then
    rustc "${flags[@]}" --test "${libs[@]}" -o probe-tests resolve.rs
    ./probe-tests --test-threads=1 --quiet | sed -E 's/; finished in [0-9.]+s$//'
fi
