#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
links=$p/../RE-008-node115-consensus-links-drop-bytes
out=${1:?fresh work directory}
jobs=${CARGO_BUILD_JOBS:-4}
test "$jobs" -le 5
cargo +1.95.0 build --offline --release --locked -j"$jobs" --target-dir "$out/deps" \
    --manifest-path "$links/Cargo.toml"
deps=$out/deps/release/deps
pin=("$deps"/libpin_project_lite-*.rlib)
heap=("$deps"/libtikv_jemallocator-*.rlib)
test "${#pin[@]}" = 1
test "${#heap[@]}" = 1
archive=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/tokio-1.53.1.crate)
test "${#archive[@]}" = 1
echo "202caea871b69668250d242070849eb495be178ed697a3e98aebce5bc81a0bed  $archive" | sha256sum -c -
for mode in baseline first repeat; do
    d=$out/$mode
    mkdir "$d"
    tar -xzf "$archive" -C "$d" --strip-components=1
    if [ "$mode" != baseline ]; then
        python3 - "$d/src/sync/mpsc/block.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
call = 'std::alloc::handle_alloc_error(Layout::new::<Block<T>>())'
assert s.count(call) == 1
s = s.replace(call, '{ let oom: fn(Layout) -> ! = std::alloc::handle_alloc_error; '
                    'oom(Layout::new::<Block<T>>()) }')
p.write_text(s)
PY
    fi
    flags=(--edition=2021 -O -Coverflow-checks=yes --cap-lints allow -Ldependency="$deps")
    rustc +1.95.0 "${flags[@]}" --out-dir="$d" --crate-name=tokio --crate-type=rlib --cfg 'feature="sync"' \
        -Cembed-bitcode=yes -Ccodegen-units=3 --extern pin_project_lite="$pin" "$d/src/lib.rs"
    rustc +1.95.0 "${flags[@]}" --out-dir="$d" --extern tokio="$d/libtokio.rlib" --extern tikv_jemallocator="$heap" \
        -Clto=thin -Csave-temps -Crelocation-model=pie -Cllvm-args=-threads="$jobs" -Clinker=true \
        -Ccodegen-units=1 -Cllvm-args=-inline-threshold=800 --crate-name=channels "$p/channels.rs"
    mkdir "$d/server"
    common=("${flags[@]}" -Clto=thin -Cllvm-args=-threads="$jobs" -Ldependency="$d"
            --extern tokio="$d/libtokio.rlib")
    messages=$p/../RE-008-node115-consensus-identity-batch-17/source/messages.rs
    rustc +1.95.0 "${common[@]}" --out-dir="$d" --crate-type=rlib --crate-name=messages -Ccodegen-units=2 "$messages"
    rustc +1.95.0 "${common[@]}" --extern messages="$d/libmessages.rlib" --cfg server \
        --extern tikv_jemallocator="$heap" -Csave-temps -Crelocation-model=pie -Clinker=true \
        -Ccodegen-units=1 -Cllvm-args=-import-instr-limit=500 --crate-name=channels \
        --out-dir="$d/server" "$p/channels.rs"
done
