#!/usr/bin/env bash
# RE-001 #3914. Replace the offset probe for Context with derived Serialize.
set -euo pipefail
d=$(realpath "$1")
p=$(dirname "$(realpath "$0")")
cd "$p/../../.."
src=research/work-items/RE-001-node115-first-party-serialize-wave4-census/harness
case ${2:-ctx} in
    ctx) tag=ctx; vectors=vectors ;;
    oracle) tag=change; vectors=oracle_vectors ;;
    exchange) tag=exchange; vectors=vectors ;;
    *) exit 2 ;;
esac
mkdir "$d/ctx" "$d/$tag.objects"
mkdir -p "$d/ctx/src/bin"
cp "$p/context.lock" "$d/ctx/Cargo.lock"
cp "$p/context.rs" "$d/ctx/src/context.rs"
cp "$p/context_vectors.rs" "$d/ctx/src/bin/vectors.rs"
sed -e 's/=1\.0\.140/=1.0.152/' -e "/^\[dependencies\]/a chrono = { path = \"$PWD/src/node115-base/vendor/chrono-0.4.38\", default-features = false, features=[\"serde\"] }" "$src/Cargo.toml" >"$d/ctx/Cargo.toml"
python3 - "$src/src/main.rs" "$d/ctx/src/main.rs" <<'PY'
from pathlib import Path
import sys

s = Path(sys.argv[1]).read_text()
def start(i):
    return s.index(f'#[repr(C)]\n#[derive(Debug)]\nstruct SerStructFam{i} {{')

s = s[:start(6)] + 'include!("context.rs");\n' + s[start(7):]
s = s.replace('    exercise_ser_json::<SerStructFam6>();',
              '    exercise_ser_json::<Context>();\n    exercise_ser_json::<VoteStatus>();')
Path(sys.argv[2]).write_text(s)
PY
if [[ $tag == exchange ]]; then
    sed -i '1,4s/Debug, serde::Serialize/Debug/' "$d/ctx/src/context.rs"
    cat "$p/checkpoint.rs" >>"$d/ctx/src/context.rs"
fi
if [[ $tag == change ]]; then
    cp "$p/oracle.rs" "$d/ctx/src/oracle.rs"
    cp "$p/oracle_vectors.rs" "$d/ctx/src/bin/"
    sed -i -e '/include!("context.rs");/a include!("oracle.rs");' \
        -e '/exercise_ser_json::<Context>();/a\    std::hint::black_box(change_pretty as fn(&Change,&mut Pretty) -> serde_json::Result<()>); expose(); exercise_ser_json::<Mode>();' \
        "$d/ctx/src/main.rs"
fi
export CARGO_TARGET_DIR="$d/target" CARGO_INCREMENTAL=0
args=(--offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$d/ctx/Cargo.toml")
(
    export KEEP="$d/$tag.objects"
    flags=("-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh"
           --cap-lints allow "--remap-path-prefix=$HOME=~")
    for lib in serde_core-1.0.229 rmp-serde-1.3.0 serde_json-1.0.152 itoa-1.0.11; do
        home=$(realpath "${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/"$lib")
        flags+=("--remap-path-prefix=$home=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}")
    done
    printf -v CARGO_ENCODED_RUSTFLAGS '%s\037' "${flags[@]}"
    export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%?}"
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc \
        --release "${args[@]}" --bin hl_node115_serialize_wave4_census -- -Ccodegen-units=16
)
# Only run our standalone Rust vector generator. It has no node input.
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' run \
    "${args[@]}" --bin "$vectors" >"$d/vectors.jsonl"
