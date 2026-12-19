#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-group-removal-2dcc970
root=$(mktemp -d work/group-removal.XXXXXX)
rustc +1.95.0 -vV
python3 -c 'import elftools, capstone, platform; print(platform.python_version(), "pyelftools", elftools.__version__, "capstone", capstone.__version__)'
sha256sum "$p/group.rs" src/node115-base/src/l1_map.rs research/work-items/RE-001-node115-alt-vote-maps/Cargo.lock
for i in 1 2; do
    d=$1/deps/x86_64-unknown-linux-gnu/release/deps
    shift
    alloc=("$d"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" = 1
    out=$root/$i
    mkdir -p "$out"
    mkdir "$out/control"
    mkdir "$out/profile16"
    rustc +1.95.0 --cfg drop_roots --edition=2024 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
        -Copt-level=3 -Ccodegen-units=16 --crate-type=lib --crate-name=hash --emit=obj \
        --cfg control --out-dir "$out/profile16" "$p/group.rs" -Adead_code -Ldependency="$d" --extern tikv_jemallocator="$alloc"
    mkdir "$out/profile5"
    rustc +1.95.0 --cfg drop_roots --edition=2024 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
        -Copt-level=3 -Ccodegen-units=5 --crate-type=lib --crate-name=hash --emit=obj \
        --cfg control --out-dir "$out/profile5" "$p/group.rs" -Adead_code -Ldependency="$d" --extern tikv_jemallocator="$alloc"
    rustc +1.95.0 --edition=2024 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
        -Copt-level=3 -Ccodegen-units=10 --crate-type=lib --crate-name=hash --emit=obj \
        --cfg control --out-dir "$out/control" "$p/group.rs" -Adead_code -Ldependency="$d" --extern tikv_jemallocator="$alloc"
    rustc +1.95.0 --edition=2024 -Csymbol-mangling-version=v0 -Coverflow-checks=yes \
        -Copt-level=3 -Ccodegen-units=10 --crate-type=lib --crate-name=hash --emit=obj \
        --out-dir "$out" "$p/group.rs" -Adead_code -Ldependency="$d" --extern tikv_jemallocator="$alloc"
    if [ "$i" = 1 ] && [ "${2:-}" = --write ]; then
        python3 "$p/compare_group.py" "$out" --write >"$out.log"
    else
        python3 "$p/compare_group.py" "$out" >"$out.log"
    fi
done
cmp "$root/1.log" "$root/2.log"
cat "$root/1.log"
echo 'Two builds agree.'
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
