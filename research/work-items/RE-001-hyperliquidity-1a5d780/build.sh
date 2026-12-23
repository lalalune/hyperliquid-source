#!/bin/bash
set -eu
packet=$(dirname "$0")
root=work/$1
dir=$root/hyper
mkdir -p "$dir"
lib=$root/x86_64-unknown-linux-gnu/release/deps
base=$dir/calendar
RUSTFLAGS=-Cembed-bitcode=yes CARGO_TARGET_DIR="$PWD/$base" CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    cargo +1.95.0 rustc --manifest-path src/node115-base/Cargo.toml --release --offline --locked --lib -j3 -- --emit=obj
chrono=("$base"/release/deps/libchrono-*.rlib)
test "${#chrono[@]}" = 1
args=(--edition=2021 -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
      -L dependency=$base/release/deps --extern chrono="$chrono")
rustc +1.95.0 --crate-type=lib --emit=obj --crate-name guard "${args[@]}" -Ccodegen-units=1 "$packet/guard.rs" -o "$dir/guard.o"
args+=(-L dependency=$lib -L dependency=$root/release/deps)
for dep in alt_state_decode serde rmp_serde serde_json;do
    r=("$lib/lib$dep"-*.rlib)
    test "${#r[@]}" = 1
    args+=(--extern "$dep=${r[0]}")
done
sed '/^fn main()/,$d' "$root/full/main.rs" >"$dir/main.rs"
cat >>"$dir/main.rs" <<'RS'
fn main() {
    use std::hint::black_box;
    black_box(hyp::read as fn(&[u8]) -> _);
    black_box(hyp::json as fn(&str) -> _);
    black_box(hyp::skip as fn(&[u8]) -> _);
}
RS
rustc +1.95.0 --crate-type=rlib --crate-name hyp "${args[@]}" -Ccodegen-units=16 "$packet/h.rs" -o "$dir/libhyp.rlib"
rustc +1.95.0 --crate-name hyp_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    -Clink-arg="$dir/guard.o" --extern hyp=$dir/libhyp.rlib "$dir/main.rs" --out-dir "$dir"
# Negative control. The same types with a required second field.
control=$dir/required
mkdir -p "$control"
sed '/serde(default = "default_guard")/d' "$packet/h.rs" >"$control/h.rs"
rustc +1.95.0 --crate-type=rlib --crate-name hyp "${args[@]}" -Adead_code -Ccodegen-units=16 "$control/h.rs" -o "$control/libhyp.rlib"
rustc +1.95.0 --crate-name hyp_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    -Clink-arg="$dir/guard.o" --extern hyp=$control/libhyp.rlib "$dir/main.rs" --out-dir "$control"
# Same declaration with two further users of io::Error destruction.
upper=$dir/upper
mkdir -p "$upper"
cat "$packet/h.rs" "$packet/cleanup.rs" >"$upper/h.rs"
sed '/^fn main()/a\    hyp::io_error_users();' "$dir/main.rs" >"$upper/main.rs"
rustc +1.95.0 --crate-type=rlib --crate-name hyp "${args[@]}" -Ccodegen-units=16 "$upper/h.rs" -o "$upper/libhyp.rlib"
rustc +1.95.0 --crate-name hyp_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    -Clink-arg="$dir/guard.o" --extern hyp=$upper/libhyp.rlib "$upper/main.rs" --out-dir "$upper"
