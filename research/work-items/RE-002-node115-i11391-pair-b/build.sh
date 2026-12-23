#!/usr/bin/env bash
# From repository root. Builds are sequential. No probe or node is executed.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true TARGET=x86_64-unknown-linux-gnu
export RUSTUP_TOOLCHAIN=1.95.0 RUSTC=rustc CARGO_PKG_VERSION_PATCH=229
[[ $1 =~ ^[A-Za-z0-9_-]+$ ]]
packet=$PWD/research/work-items/RE-002-node115-i11391-pair-b
root=$PWD/work/i11391-pair-b/$1
mkdir -p work/i11391-pair-b
mkdir "$root"
export TMPDIR="$root"
rustc -vV
python3 -B - "$root" <<'PY'
import hashlib, os, sys, tarfile, tomllib
from pathlib import Path
lock = Path("research/work-items/RE-002-node115-chrono-uint-wave18-census/harness/Cargo.lock").read_bytes()
assert hashlib.sha256(lock).hexdigest() == "583fad2adbe7c3ed01044182872f53335ec049e99126ce12b30e7d4d166ebbdc"
cache = Path(os.getenv("CARGO_HOME", Path.home()/".cargo"))/"registry/cache/index.crates.io-1949cf8c6b5b557f"
for stem in ("num-traits-0.2.19","iana-time-zone-0.1.65","serde_core-1.0.229","serde-1.0.229","chrono-0.4.38"):
    path = cache/(stem+".crate")
    [item] = [p for p in tomllib.loads(lock.decode())["package"] if p["name"]+"-"+p["version"] == stem]
    if hashlib.sha256(path.read_bytes()).hexdigest() != item["checksum"]:
        raise ValueError(stem)
    print(stem, item["checksum"])
    with tarfile.open(path) as archive:
        archive.extractall(sys.argv[1], filter="data")
PY
cd "$root"
common=(--edition=2021 -Copt-level=3 -Coverflow-checks=on -Cllvm-args=-threads=1)
build_library() {
    rustc "${common[@]}" --crate-type=rlib -Clinker-plugin-lto --cap-lints allow "$@"
}
std=(--cfg 'feature="std"')
build_library --crate-name num_traits num-traits-0.2.19/src/lib.rs --cfg has_total_cmp "${std[@]}"
build_library --crate-name iana_time_zone iana-time-zone-0.1.65/src/lib.rs --cfg 'feature="fallback"'
for name in serde_core serde; do
    mkdir "$name"
    export OUT_DIR="$PWD/$name"
    rustc --edition=2021 "$name-1.0.229/build.rs" -o "$name/build"
    "$name/build" > "$name/build.log"
    extra=(--cfg 'feature="result"')
    if [[ $name == serde ]]; then
        extra=(--cfg if_docsrs_then_no_serde_core --extern serde_core=libserde_core.rlib)
    fi
    build_library --crate-name "$name" "$name-1.0.229/src/lib.rs" "${std[@]}" --cfg 'feature="alloc"' "${extra[@]}"
done
unset OUT_DIR
for n in 16 8 15 17 bare16 1 2 4 12 14 18 24 32 64 256 3 5 6 7 9 10 11 13 19 20 21 22 23 25 26 27 28 29 30 31; do
    mkdir "$n"
    serde=(--cfg 'feature="serde"' --extern serde=libserde.rlib)
    if [[ $n == bare16 ]]; then serde=(); fi
    build_library --crate-name chrono chrono-0.4.38/src/lib.rs "${std[@]}" --cfg 'feature="alloc"' \
        --cfg 'feature="clock"' --cfg 'feature="now"' "${serde[@]}" -L dependency=. \
        --extern num_traits=libnum_traits.rlib --extern iana_time_zone=libiana_time_zone.rlib \
        -Ccodegen-units="${n#bare}" --emit=llvm-ir,link --out-dir "$n"
    rustc "${common[@]}" -Ccodegen-units=16 -Clto=thin -Clink-arg=-Wl,--emit-relocs \
        -L dependency=. --extern chrono="$n/libchrono.rlib" "$packet/probe.rs" -o "$n/probe"
    echo "linked $n"
done
