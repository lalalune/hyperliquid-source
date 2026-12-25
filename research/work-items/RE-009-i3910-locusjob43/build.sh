#!/usr/bin/env bash
# Compile unlinked ET_REL code only from published independently authored probes and dependencies.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
export RUSTUP_TOOLCHAIN=1.95.0 RUSTUP_AUTO_INSTALL=0 RAYON_NUM_THREADS=1
w=research/work-items
r=$w/RE-002-node115-abci-rayon-joins
a=$w/RE-009-node115-abci-locus-parallel
z=$w/RE-009-node115-abci-root-node-drop/probe.rs
k=$w/RE-002-rayon-locus-worker
q=$w/RE-002-rayon-list-complete/probe
mkdir "$1"
base=$(cd "$1" && pwd)
mkdir "$base"/{a,b}
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 build -j1 --release --offline --locked --manifest-path "$r/Cargo.toml" \
    --target-dir "$base/vendor" -p rayon
cp "$a"/{parallel,nested,tests}.rs "$a"/fields.tsv src/node115-db/src/{root_dispatch,snapshot_root}.rs "$base/a/"
cp "$w/RE-009-node115-locus-context-root-captures/captures.tsv" "$base/a/"
sed '/^pub enum Node {/,$d' "$z" > "$base/a/layout.rs"
cat >> "$base/a/layout.rs" <<'RS'

#[cfg(test)]
pub fn blank() -> Sink { Sink { _head: [0; 18], open: 0, _tail: [0; 441] } }
RS
(
    cd "$base/a"
    d="$base/vendor/release/deps"
    lib=("$d"/librayon-*.rlib)
    flags=(+1.95.0 --edition=2024 -Coverflow-checks=true -Cllvm-args=-threads=1 -L "dependency=$d"
           --extern "rayon=$lib" --crate-name=parallel -O)
    rustc "${flags[@]}" --crate-type=lib --emit=obj -Ccodegen-units=1 -Cllvm-args=-inline-threshold=0 parallel.rs
    rustc "${flags[@]}" --crate-type=staticlib --emit=obj -Ccodegen-units=16 -Clto=thin parallel.rs
)
du -sh "$base"
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
    build -j1 --release --offline --locked --manifest-path "$q/Cargo.toml" \
    --target-dir "$base/registry" -p rayon -p tikv-jemallocator
cp src/node115-db/src/{root_dispatch,snapshot_root}.rs "$base/b/"
sed -n '/^use std::io::{BufWriter, Write};/,/^const _: () = assert!/p' "$z" > "$base/b/layout.rs"
sed 's/use std::io::Sink;/mod layout; use layout::Sink;/' "$k/main.rs" > "$base/b/main.rs"
d="$base/registry/release/deps"
ext=()
for name in rayon tikv_jemallocator; do
    lib=("$d"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    ext+=(--extern "$name=$lib")
done
for n in 14 13; do
    mkdir "$base/b$n"
    rustc +1.95.0 --edition=2021 -L "dependency=$d" -Copt-level=3 -Coverflow-checks=yes \
        "${ext[@]}" --crate-name probe -Ccodegen-units="$n" --emit=obj -Clto=thin \
        --out-dir "$base/b$n" "$base/b/main.rs"
    du -sh "$base"
done
(
    cd "$base/a"
    mkdir "$base/linked"
    d="$base/vendor/release/deps"
    lib=("$d"/librayon-*.rlib)
    rustc +1.95.0 --edition=2024 -Coverflow-checks=true -Cllvm-args=-threads=1 -L "dependency=$d" \
        --extern "rayon=$lib" --crate-name=parallel -O --crate-type=staticlib -Csave-temps \
        -Ccodegen-units=16 -Clto=thin parallel.rs --out-dir "$base/linked"
    find "$base/linked" -type f ! -name '*.rcgu.o' -delete
)
for n in 14 13; do
    out="$base/obj$n"
    mkdir "$out"
    rustc +1.95.0 --edition=2021 -L "dependency=$d" -Copt-level=3 -Coverflow-checks=yes \
        "${ext[@]}" --crate-name probe -Ccodegen-units="$n" -Clinker=true -Csave-temps -Clto=thin \
        --out-dir "$out" "$base/b/main.rs"
    find "$out" -type f ! -name '*.rcgu.o' -delete
    du -sh "$base"
done
# Reuse the leaf probe's successful input and its direct error-drop control.
writer=$w/RE-009-i3923-abci-root-leaf-drop/writer.rs
for v in shim direct; do
    out="$base/$v"
    mkdir "$out"
    python3 -B - "$z" "$writer" "$v" "$out/leaf.rs" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text()
leaf = source[:source.index("impl Write for Sink")] + Path(sys.argv[2]).read_text()
leaf += source[source.index("pub type Payload"):]
f = "cleanup::error_drop" if sys.argv[3]=="shim" else "std::ptr::drop_in_place"
Path(sys.argv[4]).write_text(leaf.replace("fn main() {", "fn main() {\n    std::hint::black_box("+
                                          f+"::<std::io::Error> as *const ());"))
PY
    (
        cd "$out"
        rustc +1.95.0 --target=x86_64-unknown-linux-gnu --crate-type=bin -O \
            -Csymbol-mangling-version=v0 -Clto=thin --edition=2024 -Ccodegen-units=2 \
            -Coverflow-checks=true -Cllvm-args=-threads=1 -Csave-temps -Clinker=true \
            -Adead_code leaf.rs
        find . -type f ! -name '*.rcgu.o' ! -name 'leaf.rs' -delete
    )
done
du -sh "$base"

