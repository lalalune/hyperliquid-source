#!/usr/bin/env bash
set -eu
out=$(realpath -m "$1")
bash research/work-items/RE-008-i3926-forward-drop-5a3ad30/build.sh "$out"
cd "$out"
cat prefix.rs "$OLDPWD/research/work-items/RE-008-i3926-forward-drop-5a3ad30/forward.rs" >node.rs
deps=target/release/deps
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$deps" --extern tokio="${tokio[0]}")
outline='-Cllvm-args=-force-attribute=_ZN4core3ptr38drop_in_place$LT$messages..Message$GT$17h4f9ef91f9183cca2E:noinline'
for variant in outline wide; do
    mkdir "$variant"
    if test "$variant" = wide; then
        # Grow only Task::Tick from 48 to 80 bytes.
        grep -F 'Tick([u64; 6])' messages.rs
        sed -i 's/Tick(\[u64; 6\])/Tick([u64; 10])/' messages.rs
    fi
    rustc "${flags[@]}" --crate-type rlib -Ccodegen-units=1 -Cembed-bitcode=yes messages.rs
    rustc "${flags[@]}" "$outline" -Ccodegen-units=4 --extern messages=libmessages.rlib \
        -Cembed-bitcode=yes --crate-type=rlib node.rs
    rustc "${flags[@]}" "$outline" -Ldependency=. -Ccodegen-units=1 --extern node=libnode.rlib \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-inline-threshold=225 \
        -Csave-temps -Clto=thin --out-dir "$variant" main.rs
done
