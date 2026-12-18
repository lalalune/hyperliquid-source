#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
lock=research/work-items/RE-002-node115-dep-vendored-crates-axum-core-proof/Cargo.toml
src=research/work-items/RE-012-info-raw-tuple-115/rows.rs
# Use the captured compiler's path prefix for the panic Locations.
mapfile -t roots < <(python3 - "$lock" <<'PY'
import hashlib, json, pathlib, subprocess, sys
b = pathlib.Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(b).hexdigest() != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise SystemExit("wrong target")
m = json.loads(subprocess.check_output(["cargo", "+1.95.0", "metadata", "--format-version", "1",
    "--offline", "--locked", "--manifest-path", sys.argv[1]]))
http, = [p for p in m["packages"] if p["name"] == "http" and p["version"] == "0.2.12"]
print(pathlib.Path(http["manifest_path"]).parent)
print(b[0x43c9be:].split(b"\0", 1)[0].decode().removesuffix("/src/header/map.rs"))
PY
)
RUSTFLAGS="--remap-path-prefix=${roots[0]}=${roots[1]}" cargo +1.95.0 build --offline --locked \
    --release --manifest-path "$lock" -j5 --target-dir "$d"
deps=$d/release/deps
for mode in rows trim; do
    out=$d/$mode
    mkdir "$out"
    input=$src
    if [[ "$mode" == trim ]]; then
        sed 's/ok().map(str::to_owned)/ok().map(str::trim).map(str::to_owned)/' "$src" > "$out/rows.rs"
        input=$out/rows.rs
    fi
    flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
    rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=control" --cfg append -C codegen-units=2 --crate-type=rlib \
        --extern http=$(echo "$deps"/libhttp-*.rlib) --extern bytes=$(echo "$deps"/libbytes-*.rlib) \
        --extern axum_core=$(echo "$deps"/libaxum_core-*.rlib) "$input"
    rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,trim}/top.rows*.o >rows.sha256)
