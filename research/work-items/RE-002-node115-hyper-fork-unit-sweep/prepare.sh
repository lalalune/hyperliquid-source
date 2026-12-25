#!/usr/bin/env bash
# prepare.sh OUT: create the probe source trees OUT/{plain,fork,adapter,boxed,dispatch} from locked
# crates.io sources and the repository's patches. Run from the repository root; OUT must not exist.
set -euo pipefail
out=$1; items=$PWD/research/work-items; here=$items/RE-002-node115-hyper-fork-unit-sweep
near=$items/RE-002-i3929-p01-hyper-fork-near; recv=$items/RE-002-h1-recv-msg
mkdir "$out"
cp -R "$items/RE-002-node115-h2-prioritize-single-io/harness" "$out/plain"
cp -R "$items/RE-002-i3929-p01-hyper-fork-client/harness" "$out/fork"
cargo +1.95.0 fetch --locked --manifest-path "$out/plain/Cargo.toml" --target x86_64-unknown-linux-gnu
src=$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)")
cd "$out/fork"
for n in hyper-0.14.16 hyper-tls-0.5.0; do
  d=${n%-*}-fork; mkdir "$d"
  (cd "$src/$n"; tar --exclude=Cargo.lock --exclude=.cargo-ok --exclude=Cargo.toml.orig --exclude=.cargo_vcs_info.json -cf - .) | tar xf - -C "$d"
  chmod -R u+w "$d"
done
(cd hyper-fork; patch -p1 <../hyper-fork.patch; patch -p1 <"$near/field-order.patch")
patch -p1 <"$near/tls-only-probe.patch"
cd ..
cp -R fork adapter; patch -d adapter -p1 <"$recv/post.patch"; patch -d adapter -p1 <"$recv/adapter.patch"
cp -R fork boxed; patch -d boxed -p1 <"$here/boxed-error.patch"
cp -R boxed dispatch; patch -d dispatch -p1 <"$here/dispatch-error.patch"
