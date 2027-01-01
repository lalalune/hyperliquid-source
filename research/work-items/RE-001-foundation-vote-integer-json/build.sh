set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
p=research/work-items/RE-001-node115-foundation-unvalidated-integer-rows
out=$1
mkdir "$out"
deps="$2/x86_64-unknown-linux-gnu/release/deps"
for f in lib main; do sed 's/Unvalidated<u32>/Unvalidated<std::num::NonZeroU32>/g' "$p/src/$f.rs" > "$out/$f.rs"; done
flags=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0
       -L dependency="$deps" -L dependency="$2/release/deps" --out-dir "$out")
for name in serde serde_json rmp_serde alt_state_decode tikv_jemallocator; do
    files=("$deps/lib$name"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$name=${files[0]}")
done
rustc +1.95.0 "${flags[@]}" "$out/lib.rs" --crate-name row_reads --crate-type lib -Ccodegen-units=16
rustc +1.95.0 "${flags[@]}" "$out/main.rs" --crate-name row_reads --crate-type bin -Ccodegen-units=16 -Clto=thin -Csave-temps --extern "row_reads=$out/librow_reads.rlib"
