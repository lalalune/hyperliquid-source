#!/bin/bash
# build.sh OUT: offline ThinLTO builds of the harness, one per line of builds.txt (name features codegen-units).
# Objects are compared before linking; only the bin crate gets linker=true, so build scripts still link.
# Prints the object directories, comma-joined, for census.py --write / --verify.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); out=$1; t=x86_64-unknown-linux-gnu; dirs=()
while read -r name features units; do
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/$name CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
        cargo +1.95.0 rustc -q --release --offline --locked --target $t --manifest-path "$p/harness/Cargo.toml" \
        -p family_b_bin --features "$features" -- -C linker=true 2>/dev/null
    dirs+=("$out/$name/$t/release/deps")
done <"$p/builds.txt"
(IFS=,; echo "${dirs[*]}")
