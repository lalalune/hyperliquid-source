#!/usr/bin/env bash
# RE-010 #3925. build.sh MODE OUT [NAME_TYPE] [COUNT_TYPE] [BAND], from the repository root.
#   direct    program `direct` of the RE-010-alt-action-deserializers harness, a normal locked cargo build.
#             BAND=no leaves out drop_band.rs.
#   buffered  the RE-005-i3912-buffered-dex-vote-match recipe: 16 codegen units, ThinLTO, -import-instr-limit=260.
#             DEPS (default work/vmod-deps) holds the locked dependency build and is made when absent.
# Both use a scratch copy of the model with the types of `n`, `c` and `l` in VoteGlobalVaultModification changed.
# The compared objects are the post-ThinLTO *.rcgu.o in OUT/obj. v0 names only make the symbols readable.
set -euo pipefail
mode=${1:?direct or buffered}
root=$PWD
out=$(mkdir -p "$2" && cd "$2" && pwd)
name=${3:-UnvalidatedString}
count=${4:-Unvalidated<u64>}
band=${5:-yes}
w=research/work-items
base=RE-010-alt-action-deserializers
test ! -e "$out/t"
mkdir -p "$out/t/src" "$out/t/$w/$base" "$out/obj"
for d in src/*; do case $d in src/node115-alt-trading-action-deserialize) ;; *) ln -s "$root/$d" "$out/t/src/";; esac; done
for d in $w/*; do case $d in $w/$base) ;; *) ln -s "$root/$d" "$out/t/$w/";; esac; done
cp -r src/node115-alt-trading-action-deserialize "$out/t/src/"
cp -r $w/$base/harness "$out/t/$w/$base/"
v=$out/t/src/node115-alt-trading-action-deserialize/src/vote_global.rs
sed -i "/^pub struct VoteGlobalVaultModification/,/^}/{s/pub n: .*/pub n: Option<$name>,/;s/pub \([cl]\): .*/pub \1: Option<$count>,/}" "$v"
test "$(grep -c "pub [cl]: Option<$count>" "$v")" = 2
grep -q "pub n: Option<$name>" "$v"
h=$out/t/$w/$base/harness
if [ "$mode" = direct ] && [ "$band" = yes ]; then
    cat "$root/$w/RE-010-i3925-vault-modification-readers/drop_band.rs" >> "$h/readers/src/lib.rs"
    sed -i 's/^    votes();/    votes();\n    alt_action_readers::keep_drop_band();/' "$h/src/bin/direct.rs"
    grep -q keep_drop_band "$h/src/bin/direct.rs"
fi
cd "$out/t"
if [ "$mode" = direct ]; then
    CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build -j4 --release --offline \
        --locked --target x86_64-unknown-linux-gnu --target-dir "$out/target" --bin direct --manifest-path "$h/Cargo.toml"
    cp "$out"/target/x86_64-unknown-linux-gnu/release/deps/direct-*.rcgu.o "$out/obj/"
else
    sed 's/-Ccodegen-units=16/-Ccodegen-units=16 -Csymbol-mangling-version=v0/' \
        $w/RE-005-i3912-buffered-dex-vote-match/build.sh > "$out/recipe.sh"
    bash "$out/recipe.sh" "$out/b" "${DEPS:-$root/work/vmod-deps}" 260
    cp "$out"/b/alt_action_harness.*.rcgu.o "$out/obj/"
fi
