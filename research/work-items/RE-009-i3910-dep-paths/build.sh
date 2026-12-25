#!/usr/bin/env bash
# One offline job. No compiled program is executed.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?fresh output path}"
out=$(cd "$1" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_INCREMENTAL=0 PYTHONDONTWRITEBYTECODE=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
rustc -Vv
cargo -V
python3 -V
ar --version | sed -n '1p'
target=x86_64-unknown-linux-gnu
test "$(rustc -Vv|sed -n 's/^host: //p')" = "$target"
base64=$PWD/src/node115-db/vendor/base64-0.20.0
shlex=$PWD/src/node115-db/vendor/shlex-1.3.0
rayon=$PWD/src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0
project=$PWD/src/node115-db/checkpoint-hash/Cargo.toml
libdir=$(rustc --target "$target" --print target-libdir)
lib=("$libdir"/libstd-*.rlib)
test "${#lib[@]}" -eq 1
sha256sum "${lib[0]}" | cut -d" " -f1 | tee "$out/libstd.sha256"
member=$(ar t "${lib[0]}"|grep '\.o$')
ar p "${lib[0]}" "$member" > "$out/libstd.o"
printf '%s\n' "$member" > "$out/member.txt"
for mode in selected control; do
    dst=$out/$mode
    mkdir "$dst"
    read -r mapped64 mappedShlex mappedRayon < <(python3 - "$p/map.json" "$mode" <<'PY'
import json,sys
m=json.load(open(sys.argv[1]))
print(*(m['prefix']+'/'+m[sys.argv[2]][n] for n in ('base64','shlex','rayon')))
PY
)
    export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix=$rayon=$mappedRayon"
    cargo build -j1 --offline --locked --release --manifest-path "$project" -p rayon --target-dir "$dst/target"
    deps=$dst/target/release/deps
    rs=("$deps"/librayon-*.rlib)
    test "${#rs[@]}" = 1
    (
        cd "$dst"
        flags=(-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Cllvm-args=-threads=1)
        libs=(--crate-type=rlib --cfg 'feature="std"' --cap-lints=allow)
        rustc "${flags[@]}" "${libs[@]}" --edition=2021 --crate-name base64 --remap-path-prefix="$base64=$mapped64" "$base64/src/lib.rs"
        rustc "${flags[@]}" "${libs[@]}" --edition=2015 --crate-name shlex --remap-path-prefix="$shlex=$mappedShlex" "$shlex/src/lib.rs"
        rustc "${flags[@]}" -Clto=thin -Csave-temps --edition=2021 --crate-name dep_paths -L "dependency=$deps" \
            --extern base64=libbase64.rlib --extern shlex=libshlex.rlib --extern rayon="${rs[0]}" "$p/probe.rs" -o link
        mkdir objects
        cp link.*rcgu.o objects/
        sha256sum link
    )
done
