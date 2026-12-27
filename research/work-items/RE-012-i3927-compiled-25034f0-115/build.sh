#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
base=$(cd "$1" && pwd)
packet=$(cd "$(dirname "$0")" && pwd)
wave=$base/research/work-items/RE-012-i3927-node-runtime-dec24-wave19/harness
shared=$base/research/work-items/RE-007-node115-container-drops/probe/shared/src/main.rs
mkdir "$2"
cd "$2"
export TMPDIR=$PWD
cp "$wave/src/jem_shim.rs" .
sed '/^macro_rules! callers/,$d' "$wave/src/main.rs" >main.rs
cat "$packet/arc.rs" >>main.rs
cp "$wave/foundation/src/lib.rs" foundation.rs
# Import only the shared layout and its leaf definitions. Edition 2024 attributes.
sed -n '10p;12p;19p;29,47p;55,65p' "$shared" | sed 's/#\[no_mangle\]/#[unsafe(no_mangle)]/g' >>foundation.rs
flags='--edition=2024 --target x86_64-unknown-linux-gnu -Cembed-bitcode=yes -Awarnings -Copt-level=3 -Coverflow-checks=yes'
rustc $flags -Ccodegen-units=7 --crate-type=rlib --crate-name foundation foundation.rs
for limit in default 6 7 8 9 10; do
    mkdir "$limit"
    set --
    if [ "$limit" != default ]; then
        set -- "-Cllvm-args=-memdep-block-scan-limit=$limit"
    fi
    rustc $flags -Ccodegen-units=16 --crate-name node_runtime_dec24_wave19 \
        --extern foundation=libfoundation.rlib -Clto=thin --emit=obj --out-dir "$limit" "$@" main.rs
done
