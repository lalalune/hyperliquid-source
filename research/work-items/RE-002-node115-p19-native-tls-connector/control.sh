#!/bin/sh
# Negative control: the same harness without log's release_max_level_off feature keeps the debug! of a failed
# add_cert in TlsConnector::new and gives a longer body. Prints the size of imp::TlsConnector::new in each build.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for variant in with-feature without-feature; do
  mkdir -p "$work/$variant"
  cp -r "$here/harness/src" "$here/harness/Cargo.lock" "$work/$variant/"
  sed "s|../../../../src/hl-node|$root/src/hl-node|" "$here/harness/Cargo.toml" > "$work/$variant/Cargo.toml"
  if [ $variant = without-feature ]; then
    sed -i 's|^features = \["release_max_level_off"\]|features = []|' "$work/$variant/Cargo.toml"
  fi
  grep -A2 'dependencies.log' "$work/$variant/Cargo.toml" | tr '\n' ' '; echo
  CARGO_TARGET_DIR="$work/$variant/t" RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --quiet \
    --target x86_64-unknown-linux-gnu --manifest-path "$work/$variant/Cargo.toml" 2>/dev/null
  for f in "$work/$variant"/t/x86_64-unknown-linux-gnu/release/deps/p19_nt-*.rcgu.o; do
    case $f in *no-opt*) continue;; esac
    nm -S --defined-only "$f" 2>/dev/null | grep imp12TlsConnector3new | while read -r _ size _ _; do
      echo "$variant: native_tls::imp::TlsConnector::new $((0x$size)) bytes"
    done
  done
done
