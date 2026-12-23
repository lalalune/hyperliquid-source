#!/usr/bin/env bash
# MIT. Offline object probe only. Never link or run the node.
set -eu
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
d=${1:?need empty work directory}
case "$d" in /*) ;; *) d="$PWD/$d" ;; esac
mkdir "$d" "$d/src"
h=research/work-items/RE-002-i3929-hyper-fork-tracing-log-census/harness
patchfile=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
cp "$(dirname "$0")/probe.lock" "$d"/Cargo.lock
cp "$h"/src/lib.rs "$d"/src/
sed -e '/tikv-jemallocator/d' -e 's/"runtime"/"runtime", "stream"/' "$h"/Cargo.toml > "$d"/Cargo.toml
cat >> "$d"/Cargo.toml <<'TOML'

[lib]
crate-type = ["staticlib"]
[patch.crates-io]
hyper = { path = "hyper-fork" }
TOML
sed -e '/^#\!/d' -e '/^#\[global_allocator\]/d' -e '/^static GLOBAL/d' -e 's/hl_hf_probe:://g' -e 's/^fn main() {/#[used] static KEEP: fn() = keep_client_and_server; pub fn keep_client_and_server() {/' "$h"/src/main.rs >> "$d"/src/lib.rs
archive=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/hyper-0.14.16.crate)
test "${#archive[@]}" = 1
hash=$(grep -A3 '^name = "hyper"$' "$h"/Cargo.lock | sed -n 's/^checksum = "\(.*\)"$/\1/p')
echo "$hash  $archive" | sha256sum -c -
mkdir "$d/hyper-fork"
tar xzf "$archive" -C "$d/hyper-fork" --strip-components=1
# Drop independent cdylib/staticlib products. The consumer only requires the rlib.
sed 's/^crate-type = .*/crate-type = ["lib"]/' "$d/hyper-fork/Cargo.toml" > "$d/hyper-fork/Cargo.toml.new"
mv "$d/hyper-fork/Cargo.toml.new" "$d/hyper-fork/Cargo.toml"
args=(--offline --manifest-path "$d/Cargo.toml")
cargo +1.95.0 metadata --locked "${args[@]}" --format-version 1 --filter-platform x86_64-unknown-linux-gnu > "$d/deps.json"
for attempt in 1 2; do
  touch "$d/hyper-fork/src/lib.rs"
  cargo +1.95.0 rustc --offline --manifest-path "$d/Cargo.toml" -p hyper --lib --crate-type rlib --locked --release --target x86_64-unknown-linux-gnu --target-dir "$d/build" -- --emit=obj="$d/libselected.o" -Ccodegen-units=1 -Clto=off -Clinker-plugin-lto=no
  if test "$attempt" = 1; then
    cp "$d/libselected.o" "$d/hyper.o"
  else
    cmp "$d/libselected.o" "$d/hyper.o"
    sha256sum "$d/hyper.o"
  fi
done
for variant in stock override; do
  if test "$variant" = override; then
    patch -p1 -d "$d/hyper-fork" < "$patchfile"
  fi
  for attempt in 1 2; do
    touch "$d/src/lib.rs"
    cargo +1.95.0 rustc "${args[@]}" --lib --crate-type rlib --locked --release --target x86_64-unknown-linux-gnu --target-dir "$d/build" -- --emit=obj="$d/selected.o" -Ccodegen-units=1 -Clto=off -Clinker-plugin-lto=no
    objs="$d/selected.o"
    file "$objs" | grep -q 'ELF 64-bit LSB relocatable, x86-64'
    if test "$attempt" = 1; then
      cp "$objs" "$d/$variant.o"
    else
      cmp "$objs" "$d/$variant.o"
      sha256sum "$d/$variant.o"
    fi
  done
done
