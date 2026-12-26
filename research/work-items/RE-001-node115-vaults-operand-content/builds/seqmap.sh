#!/bin/bash
# seqmap.sh LOCKUP EDIT: seqmap harness copy with names of the packet user-state-reader
d=$PWD/$O/s; mkdir -p $d; cp -R $W/RE-001-node115-foundation-seqmap-json-visitors/harness $d/h; chmod -R u+w $d/h; R=$PWD
/usr/bin/sed -i '' -E "s#\"(\.\./)+(src/)#\"$R/\2#; s#\"(\.\./)+(RE-)#\"$R/$W/\2#" $(find $d/h -name Cargo.toml)
/usr/bin/sed -i '' 's/VaultOwnership/Ownership/g; s/VaultUserState/UserState/g' $d/h/l/src/trackers.rs
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS='-Csymbol-mangling-version=v0' cargo rustc -p seqmap_json_visitors --bin seqmap_json_visitors --manifest-path $d/h/Cargo.toml --offline --locked --release --target x86_64-unknown-linux-gnu --target-dir $d/t
