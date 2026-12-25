#!/bin/sh
# build.sh WORKDIR LABEL [...]   LABEL is tls-N, all-N, p01-N or inl-N; N is the probe's codegen-units value.
# tls: only the HTTPS client drives hyper. all: HTTPS client, HTTP client and HTTP/2 server.
# p01: driver of tls with the lockfile of RE-002-i3929-p01-hyper-fork-client.
# inl: driver of tls, with an inline hint on proto::h1::role::parse_headers (build device, see README).
# Post-LTO objects of every build are left in WORKDIR/LABEL.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
items=$(dirname "$here")
mkdir -p "$1"; work=$(cd "$1" && pwd); shift
for label in "$@"; do
  kind=${label%-*} units=${label#*-} src=$work/src-${label%-*}
  if [ ! -d "$src" ]; then
    cp -r "$here/harness" "$src"
    [ "$kind" != p01 ] || cp "$items/RE-002-i3929-p01-hyper-fork-client/harness/Cargo.lock" "$src/Cargo.lock"
    [ "$kind" != all ] || cp "$src/src/main_all.rs" "$src/src/main.rs"
    rm "$src/src/main_all.rs"
    (cd "$items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness" && cargo +1.95.0 fetch --locked)
    reg=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)/..
    cp -r "$reg/hyper-0.14.16" "$src/hyper-fork"
    cp -r "$reg/hyper-tls-0.5.0" "$src/hyper-tls-fork"
    chmod -R u+w "$src/hyper-fork" "$src/hyper-tls-fork"
    for d in hyper-fork hyper-tls-fork; do
      rm -f "$src/$d/Cargo.lock" "$src/$d/.cargo-ok" "$src/$d/Cargo.toml.orig" "$src/$d/.cargo_vcs_info.json"
    done
    (cd "$src/hyper-fork" && patch -s -p1 < "$items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch" \
      && patch -s -p1 < "$items/RE-002-i3929-p01-hyper-fork-near/field-order.patch")
    [ "$kind" != inl ] || (cd "$src/hyper-fork" && sed -i 's/^pub(super) fn parse_headers</#[inline]\n&/' src/proto/h1/role.rs \
      && [ "$(grep -A1 '^#\[inline\]$' src/proto/h1/role.rs | grep -c 'fn parse_headers<')" = 1 ])
  fi
  rm -rf "$work/target-$kind/release/deps"/hl_hf_probe-* "$work/$label"
  (cd "$src" && RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --release --locked --bin hl_hf_probe \
    --target-dir "$work/target-$kind" --config "profile.release.package.hl_hf_probe.codegen-units=$units" -q)
  mkdir "$work/$label"
  cp "$work/target-$kind"/release/deps/hl_hf_probe-*.rcgu.o "$work/$label/"
  echo "built $label"
done
