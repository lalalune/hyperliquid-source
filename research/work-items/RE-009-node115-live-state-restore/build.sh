#!/bin/bash
# build.sh OUT [plain]: derive the harnesses, build the variants of builds.txt offline and keep their optimized objects.
# A variant is name, harness, features ("-" for the defaults) and codegen units. The final link may fail (the allocator
# symbols are only declared); the compared objects exist before it.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); out=$(mkdir -p "$1" && cd "$1" && pwd); t=x86_64-unknown-linux-gnu
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
while read -r name harness features units; do
    python3 -B "$p/derive.py" "$harness" "$out/$harness-src" ${2:-}
    flags=(); [ "$features" = - ] || flags=(--no-default-features --features "$features")
    CARGO_TARGET_DIR=$out/target-$name CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units cargo +1.95.0 build -q --release --offline \
        --target $t -j "${JOBS:-4}" --manifest-path "$out/$harness-src/Cargo.toml" "${flags[@]}" >"$out/$name.log" 2>&1 || true
    mkdir -p "$out/$name"; cp "$out/target-$name/$t"/release/deps/*_bin-*.rcgu.o.rcgu.o "$out/$name/"; rm -rf "$out/target-$name"
    echo "$out/$name"
done <"$p/builds.txt"
