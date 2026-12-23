set -eu
d=target/release/deps
args=()
for dep in anyhow bytes rmp_serde serde_json tikv_jemallocator; do
 f=($d/lib$dep-*.rlib)
 test "${#f[@]}" = 1
 args+=(--extern "$dep=${f[0]}")
done
rustc +1.95.0 --edition=2021 --crate-name node115_error_drop --crate-type staticlib -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=4 -Cllvm-args=--inline-threshold=$1 -L dependency=$d "${args[@]}" -Awarnings src/lib.rs -o ../direct$1.a
