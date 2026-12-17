set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=$1
mkdir "$out"
items=$(dirname "$here")
rustc +1.95.0 --edition=2024 --crate-type=lib -Copt-level=3 -Coverflow-checks=true --emit=obj -o "$out/thunk.o" "$here/thunk.rs"
for kind in maps lists; do
    mkdir "$out/$kind"
    (cd "$here" && python3 -B -c "import rows,sys; sys.stdout.write(rows.$kind())") > "$out/$kind/$kind.rs"
    cp "$items/RE-002-node115-elf-root-$kind/root.rs" "$items/RE-002-node115-elf-root-$kind/build.sh" "$out/$kind/"
    bash "$out/$kind/build.sh" "$out/$kind/out"
done
