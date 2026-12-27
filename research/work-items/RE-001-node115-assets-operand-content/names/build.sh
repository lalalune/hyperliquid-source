#!/bin/bash
# build.sh: the harness RE-001-node115-foundation-l1-map-serde-visitors with two names of #115 (read there, not predicted):
# the quantity `Ntl` where the harness reads `Wei`, and the pair `UsdcNtlScaleSerde(f64, Token)` where it reads a record of two fields.
h=$PWD/$O/n; mkdir -p $O; cp -R $W/RE-001-node115-foundation-l1-map-serde-visitors/harness $h; chmod -R u+w $h
find $h -name Cargo.toml | xargs /usr/bin/sed -i '' -E "s@\"(\.\./)+src/@\"$PWD/src/@"
find $h/l $h/l2 $h/l3 $h/l4 $h/b -name '*.rs' | xargs perl -pi -e 's/\bWei\b/TMP_/g; s/\bNtl\b/Wei/g; s/\bTMP_\b/Ntl/g'
perl -0pi -e 's/pub struct VaultOwnership \{.*?\n\}/pub struct UsdcNtlScaleSerde(pub f64, pub crate::Token);/s; s/\bVaultOwnership\b/UsdcNtlScaleSerde/g' $h/l/src/trackers.rs
CARGO_TARGET_DIR=$PWD/$O/t cargo build --release --offline --locked --target x86_64-unknown-linux-gnu --config "profile.release.codegen-units=4" --manifest-path $h/Cargo.toml
rustc --edition=2021 --crate-name growth -Copt-level=3 -Coverflow-checks=yes -Clto=thin $P/../names/growth.rs -o $O/g
