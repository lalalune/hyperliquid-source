#!/bin/bash
# vser.sh NAME PATCH...: the vault-rmp-serialize harness (or $BASE) with patches, built once
n=$1; shift; d=$PWD/$O/$n; mkdir -p $d; cp -R ${BASE:-$W/RE-001-i3925-vaults-vault-rmp-serialize/harness} $d/harness; chmod -R u+w $d/harness
R=$PWD; /usr/bin/sed -i '' -E "s#\"(\.\./)+(src/)#\"$R/\2#; s#\"(\.\./)+(RE-)#\"$R/$W/\2#" $(find $d/harness -name Cargo.toml)
for p in "$@"; do (cd $d/harness && /usr/bin/patch -s -p1 < $R/$W/$p) || echo "PATCH $p failed"; done
[ -n "${EDIT:-}" ] && (cd $d && eval "$EDIT")
CARGO_TARGET_DIR=$d/out RUSTFLAGS="${FLAGS:-}" cargo build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path $d/harness/Cargo.toml
