set -eu
root=$1
p=research/work-items/RE-001-node115-residual-content-visitors
deps=$root/target/release/deps
extern=()
for lib in serde serde_json rmp_serde alt_state_decode; do
  libs=("$deps"/lib"$lib"-*.rlib)
  test "${#libs[@]}" = 1
  extern+=(--extern "$lib=${libs[0]}")
done
mkdir -p "$2"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csave-temps -Ccodegen-units=16 -Clto=thin -Csymbol-mangling-version=v0 \
 --emit=link --extern jem_abi="$root/abi/libjem_abi.rlib" --out-dir "$2" -L dependency="$deps" "${extern[@]}" \
 --crate-name content_bin "$p/probe.rs"
