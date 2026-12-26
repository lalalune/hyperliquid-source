#!/bin/bash
# the change of RE-010-i3925-pvs-pretty to the harness of RE-008-node115-staking-pretty-json-pair
h=$T/pvs; cp -R $W/RE-008-node115-staking-pretty-json-pair/harness $h; v=$PWD/src/node-runtime/vendor
sed -i 's/pub struct Delegations { [^}]*}/pub struct Delegations { pub mptc: u64, pub ptc: u64 }/' $h/src/main.rs; grep -c 'mptc: u64' $h/src/main.rs
RUSTFLAGS="-Csave-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/$O/t cargo --config 'source.crates-io.replace-with="vendored"' --config "source.vendored.directory=\"$v\"" rustc --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path $h/Cargo.toml -- -Clinker=true
