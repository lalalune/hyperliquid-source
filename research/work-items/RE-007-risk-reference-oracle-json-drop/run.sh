#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-002-node115-elf-json-struct-readers
cfg=research/work-items/RE-007-risk-oracle-configs-json
root=$(mktemp -d work/ref-json.XXXXXXXX)
echo "$root" >&2
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
for pass in a b; do
    out="$root/$pass"
    mkdir "$out"
    cp -R "$base/src" "$out/"
    cp "$base/Cargo.lock" "$out/"
    sed "s@\"\\.\\./@\"$PWD/research/work-items/@g" "$base/Cargo.toml" >"$out/Cargo.toml"
    cat "$cfg/lib.rs" "$p/fields.rs" >"$out/src/lib.rs"
    sed -i 's/structs::all();/structs::all(); structs::extra(); structs::oracle_extra();/' "$out/src/main.rs"
    cat "$cfg/root.rs" "$p/entry.rs" >>"$out/src/first.rs"
    cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --bin json_struct_readers --offline --locked --release -j4 -- -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=75 >"$out/build.log" 2>&1
done
python3 -B "$p/verify.py" "$root" "$@"
