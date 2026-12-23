#!/usr/bin/env bash
set -eu
d=$(realpath -m "$1")
h=research/work-items/RE-002-i3929
r=${CARGO_HOME:-$HOME/.cargo}/registry/src
mkdir -p "$d/fork"
export CARGO_PROFILE_RELEASE_STRIP=none CFLAGS=-g0 CARGO_INCREMENTAL=0
cp -r "$h-p01-hyper-fork-client/harness"/{Cargo.toml,Cargo.lock,src,hyper-fork.patch} "$d/fork/"
cp -r "$r"/*/hyper-0.14.16 "$d/fork/hyper-fork"
cp -r "$r"/*/hyper-tls-0.5.0 "$d/fork/hyper-tls-fork"
chmod -R u+w "$d/fork/hyper-fork"
(cd "$d/fork/hyper-fork" && patch -p1 --fuzz=0 <../hyper-fork.patch)
compile() {
  RUSTFLAGS="$4" cargo +1.95.0 rustc --release --locked --offline -j4 --bin "$1" \
    --manifest-path "$2/Cargo.toml" --target-dir "$d/${3/errors/rpc}.out" -- -Clink-arg=-Wl,--emit-relocs
  cp "$d/${3/errors/rpc}.out/release/$1" "$d/$3.elf"
  sha256sum "$d/$3.elf"
}
compile hl_hf_probe "$d/fork" fork "--remap-path-prefix=$d/fork/hyper-fork=z_forks/hyper-fork --remap-path-prefix=hyper-fork=z_forks/hyper-fork"
jr=("$r"/*/jsonrpsee-core-0.26.1)
compile hl_jritoa_probe "$h-jsonrpsee-itoa-census/harness" rpc "--remap-path-prefix=$jr=/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-core"
mkdir -p "$d/errors/src"
cp -r "$h-jsonrpsee-itoa-census/harness"/{Cargo.toml,Cargo.lock,src} "$d/errors/"
sed -i '/^fn main() {/a\    use jsonrpsee_core::__reexports::{log_fail_parse, log_fail_parse_as_object};\n    bb((log_fail_parse as *const (), log_fail_parse_as_object as *const ()) );' "$d/errors/src/main.rs"
compile hl_jritoa_probe "$d/errors" errors "--remap-path-prefix=$jr=/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-core"
