#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-set-pop-2dd0350
root=$(mktemp -d work/set-pop.XXXXXX)
rustc +1.95.0 -vV
python3 -c 'import elftools, capstone, platform; print(platform.python_version(), "pyelftools", elftools.__version__, "capstone", capstone.__version__)'
sha256sum "$p/pop.rs" "$p/set.rs" src/node115-base/src/l1_map.rs research/work-items/RE-001-node115-alt-vote-maps/Cargo.lock
for i in 1 2; do
    d=$1/deps/x86_64-unknown-linux-gnu/release/deps
    shift
    alloc=("$d"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    out=$root/$i
    mkdir -p "$out"
    cat src/node115-base/src/l1_map.rs "$p/pop.rs" >"$out/l1_map.rs"
    cp "$p/set.rs" "$out/set.rs"
    rustc +1.95.0 --edition=2024 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
        -Copt-level=3 -Ccodegen-units=16 --crate-type=lib --crate-name=set -Cllvm-args=-inline-threshold=305 --emit=obj \
        --out-dir "$out" "$out/set.rs" -Adead_code -Ldependency="$d" --extern tikv_jemallocator="$alloc"
    if [ "$i" = 1 ] && [ "${2:-}" = --write ]; then
        python3 "$p/compare_pop.py" "$out" --write >"$out.log"
    else
        python3 "$p/compare_pop.py" "$out" >"$out.log"
    fi
done
cmp "$root/1.log" "$root/2.log"
cat "$root/1.log"
echo 'Two builds agree.'
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
