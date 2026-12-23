#!/usr/bin/env bash
# RE-007 / #3916. All generated files stay below a fresh ignored work directory.
set -euo pipefail
export CARGO_BUILD_JOBS=1
export RUSTFLAGS="--remap-path-prefix=$PWD=."
target=x86_64-unknown-linux-gnu
root=${1:?pass a new directory under work/}
[[ $root == work/* && ! -e $root ]]
mkdir -p "$root"
rustc +1.95.0 -vV
cargo +1.95.0 -V
for build in one two; do
    out=$root/$build
    mkdir "$out"
    cargo +1.95.0 rustc --quiet --offline --locked --release --target "$target" \
        --manifest-path src/node115-risk-book-chain/Cargo.toml \
        --target-dir "$out/target" -- -Clinker=/usr/bin/true
    deps=$out/target/$target/release/deps
    maps=("$deps"/libindexmap-*.rlib)
    [[ ${#maps[@]} == 1 && -f ${maps[0]} ]]
    route=src/node115-risk-spot-price-route
    rustc +1.95.0 --target "$target" --crate-type=rlib -O "$route/ext.rs" --out-dir "$out"
    for mode in baseline slice fixed; do
        mkdir "$out/$mode"
        # Only main receives the additional use. Keep the route and book code unchanged.
        python3 - "$mode" "$out/$mode/main.rs" <<'PY'
from pathlib import Path
import sys
mode, dest = sys.argv[1:]
s = Path('src/node115-risk-spot-price-route/main.rs').read_text()
s = s.replace('../node115-risk-book-chain/src/main.rs', str(Path('src/node115-risk-book-chain/src/main.rs').resolve()))
if mode != 'baseline':
    shape = {'slice': '[u8]', 'fixed': '[u8; 20]'}[mode]
    line = f'    black_box(keep_write as fn(&mut std::hash::DefaultHasher, &{shape}));'
    assert s.count('fn main() {') == 1
    s = s.replace('fn main() {', 'fn main() {\n' + line)
    s += f'\nfn keep_write(h: &mut std::hash::DefaultHasher, k: &{shape}) {{ std::hash::Hasher::write(h, k) }}\n'
Path(dest).write_text(s)
PY
        (
            cd "$out/$mode"
            rustc +1.95.0 --target "$target" --edition=2021 --emit=obj \
                -L "dependency=../target/$target/release/deps" --extern "indexmap=../target/$target/release/deps/${maps[0]##*/}" \
                --extern ext=../libext.rlib -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes main.rs
        )
        printf 'compiled %s/%s\n' "$build" "$mode"
    done
done
