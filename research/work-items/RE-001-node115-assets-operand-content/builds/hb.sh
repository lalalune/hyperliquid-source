#!/bin/bash
# hb.sh MANIFEST UNITS|- [cargo args]: build a packet harness in the release profile (UNITS codegen units for every crate)
m=$1; u=$2; shift 2
[ "$u" = - ] || export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$u
export CARGO_TARGET_DIR=$PWD/$O/t
cargo build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path $W/$m "$@"
