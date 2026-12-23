#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
h="$p/../RE-002-i11389-p20-decimal-display/harness"
out=$(mktemp -d work/decimal.XXXXXX)
export CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps'
for n in 16 2 6; do
    args=()
    if ((n != 16)); then
        args+=(--config "profile.release.package.rust_decimal.codegen-units=$n")
    fi
    cargo +1.95.0 build --offline --locked --release -j 2 --target-dir "$out" \
        --manifest-path "$h/Cargo.toml" "${args[@]}" >"$out/build$n.log" 2>&1 || {
        tail "$out/build$n.log" >&2
        exit 1
    }
    mkdir "$out/$n"
    mv "$out"/release/deps/rdd-*rust_decimal*.rcgu.o "$out/$n/"
done
python3 "$p/verify.py" "$out" >"$out/result"
diff -u "$p/offline.log" "$out/result"
(cd "$p" && sha256sum -c MANIFEST.sha256)
