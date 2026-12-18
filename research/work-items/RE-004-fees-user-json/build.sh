#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-user-collection
q=research/work-items/RE-004-fees-user-json
d=work/fees-user-collection
out=work/fees-user-json
mkdir -p "$out"
rustc +1.95.0 -Vv
libs=work/fees-tracker-field/trade/release/deps
# Compile the vendored JSON and memchr revisions used by the vote-fee probe.
(
out="$out/reader"
mkdir -p "$out"
deps=work/fees-tracker-field/trade/release/deps
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
v=src/global-constants/vendor
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 "${flags[@]}" --crate-name memchr --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="alloc"' --out-dir "$out" "$v/memchr-2.8.2/src/lib.rs"
flags+=(-L dependency="$deps")
opts=(--extern "memchr=$out/libmemchr.rlib")
for dep in itoa serde_core zmij; do opts+=(--extern "$dep=$(one "$deps"/lib"$dep"-*.rlib)"); done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type rlib -Cembed-bitcode=yes \
    "${opts[@]}" --cfg 'feature="std"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
    --cfg 'feature="default"' --cfg 'fast_arithmetic="64"' --out-dir "$out" "$v/serde_json-1.0.152/src/lib.rs"
)
args=(-L "dependency=$out/reader" --edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Ccodegen-units=16 -L "dependency=$d/api/release/deps")
for dep in serde_json indexmap serde tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    if test "$dep" = serde_json; then files=("$out/reader/libserde_json.rlib"); fi
    if test "$dep" = indexmap; then files=("$d"/api/release/deps/libindexmap-*.rlib); fi
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
flags=(--cfg 'feature="lookups"' --cfg 'feature="value-drops"')
# ExpectedLen formats the number of bytes. The outer string ends at its argument.
sed -e 's/"length of {}", b.len() \* 2/"{} bytes", b.len()/' \
    -e 's/"length between ({}; {}]", min \* 2, b.len() \* 2/"between ({}; {}] bytes", { *min }, b.len()/' \
    -e 's/containing {} bytes", self.len/containing {}", self.len/' \
    "$d/model.rs" >"$out/bytes.rs"
for run in a b no_io; do
    mkdir -p "$out/$run"
    {
        if test "$run" = no_io; then
            sed '/^pub fn states.*{$/a\    expose();' "$out/bytes.rs"
        else
            sed '/^pub fn states.*{$/a\    std::hint::black_box(SECOND);\n    expose();' "$out/bytes.rs"
        fi
        sed -n '1,/^}$/p' research/work-items/RE-004-fees-user-sequence/context.rs
        if test "$run" != no_io; then cat "$q/context.rs"; fi
    } >"$out/$run/model.rs"
    input="$out/$run/model.rs"
    if test "$run" = b; then
        cmp "$input" "$out/a/model.rs"
        input="$out/a/model.rs"
    fi
    sha256sum "$out/$run/model.rs"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-type rlib --crate-name model -Cembed-bitcode=yes \
        -o "$out/$run/libmodel.rlib" "$input"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-name fee -Clto=thin -Csave-temps --out-dir "$out/$run" \
        --extern model="$out/$run/libmodel.rlib" "$p/entry.rs"
    nm -SC "$out/$run/fee" | grep FeeUserState | grep -E 'serde_json.*(deserialize_struct|next_element_seed)'
done
rustc +1.95.0 "${args[@]}" "${flags[@]}" --test "$out/a/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
