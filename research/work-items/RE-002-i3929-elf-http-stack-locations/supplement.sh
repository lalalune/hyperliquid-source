#!/usr/bin/env bash
set -eu
p=research/work-items/RE-002-i3929-h2-tracing-log-census/harness
d=$1
mkdir -p "$d/src"
cp "$p"/Cargo.{toml,lock} "$d/"
cp "$p"/src/{lib,main}.rs "$d/src/"
cp research/work-items/RE-002-i3929-elf-http-locations/aux.rs "$d/src/"
sed -i '/^\[dependencies\]/a bytes = "=1.11.1"\nhttp = "=0.2.12"' "$d/Cargo.toml"
sed -i 's/^opt-level = 3/opt-level = 0/;s/lto = "thin"/lto = false/' "$d/Cargo.toml"
sed -i '/^name = "hl_h2_probe"$/,/^]/s/^ "h2",$/ "bytes",\n "h2",\n "http",/' "$d/Cargo.lock"
cat >>"$d/src/main.rs" <<'RS'

mod aux;
#[used]
static ROOTS: (fn(&mut http::HeaderMap, http::HeaderMap, http::HeaderValue),
               fn(&mut Vec<u8>, &[u8], usize) -> bytes::Bytes) = (aux::headers, aux::buffer);
RS
sed -i '/let rt = tokio/a\    bb(ROOTS);\n    rt.block_on(aux::channel(bb(8)));\n    let (_, mut rx) = tokio::sync::mpsc::channel(1);\n    rt.block_on(aux::wait(\&mut rx, std::sync::Arc::new(tokio::sync::Semaphore::new(1))));' "$d/src/main.rs"
p=$d
export CFLAGS=-g0 CARGO_INCREMENTAL=0
flags=""
for spec in h2-0.3.26:h2 http-0.2.12:http-0.2.12 hyper-0.14.29:hyper bytes-1.11.1:bytes tokio-1.53.1:tokio; do
  path=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"${spec%:*}")
  test "${#path[@]}" = 1
  test -f "$path/Cargo.toml"
  flags+=" --remap-path-prefix=$path=/home/ubuntu/hl/code_Mainnet/z_vendor/${spec#*:}"
done
RUSTFLAGS="$flags" cargo +1.95.0 rustc --release --locked --offline -j2 --bin hl_h2_probe \
  --manifest-path "$p/Cargo.toml" --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/hl_h2_probe" "$d/base"
sha256sum "$d/base"
