#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-level-lookup-2dcfc90
root=${1:-$(mktemp -d work/level.XXXXXX)}
sha256sum src/node115-base/src/l1_map.rs "$p/level.rs"
rustc +1.95.0 -vV
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
for i in 1 2; do
    mkdir -p "$root/$i"
    rustc +1.95.0 --edition=2024 --target x86_64-unknown-linux-gnu -Copt-level=3 \
        -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Ccodegen-units=4 \
        -Csave-temps --crate-name=level --crate-type=lib --emit=obj \
        --out-dir "$root/$i" -Adead_code "$p/level.rs"
    if [ "${2:-}" = --write ] && [ "$i" = 1 ]; then
        python3 "$p/lookup.py" "$root/$i" --write >"$root/$i.log"
    else
        python3 "$p/lookup.py" "$root/$i" >"$root/$i.log"
    fi
done
cmp "$root/1.log" "$root/2.log"
cat "$root/1.log"
echo 'Two builds agree.'
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
