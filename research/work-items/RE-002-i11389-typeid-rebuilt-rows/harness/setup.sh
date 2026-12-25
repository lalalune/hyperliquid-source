#!/bin/sh
# Make z_forks/hyper-fork from the crates.io source of hyper 0.14.16. $1: a directory that holds hyper-0.14.16
# (default: the cargo registry cache). itoa 1 is the dependency that the TypeIds of the node prove for the fork.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=${1:-$(dirname "$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)")}
rm -rf "$here/z_forks/hyper-fork"
mkdir -p "$here/z_forks"
cp -r "$src/hyper-0.14.16" "$here/z_forks/hyper-fork"
cd "$here/z_forks/hyper-fork"
chmod -R u+w .
rm -rf Cargo.lock Cargo.toml.orig .cargo-ok .cargo_vcs_info.json .cargo-checksum.json
sed -i '/^\[dependencies.itoa\]/,/^$/s/^version = .*/version = "1.0.5"/; /^\[dev-dependencies/,/^$/d; /^\[target.*dev-dependencies/,/^$/d' Cargo.toml
patch -s -p1 < "$here/../../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch"
# itoa 1 has no `write`. The panic lines of the node below this call are unshifted, so the fork changed it in one line.
sed -i '840s/let _ = ::itoa::write(&mut dst, len);/extend(dst, ::itoa::Buffer::new().format(len).as_bytes());/' src/proto/h1/role.rs
