#!/usr/bin/env bash
# RE-001 #3914. Build both cleanup contexts from the same ValueState source.
set -euo pipefail
d=$(realpath "$1")
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh -Csymbol-mangling-version=v0 --cap-lints allow --remap-path-prefix=$HOME=~"
for lib in serde_core-1.0.229 rmp-serde-1.3.0; do
    src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/"$lib")
    test -d "${src[0]}"
    RUSTFLAGS+=" --remap-path-prefix=${src[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}"
done
for lib in primitive-types-0.12.2 impl-serde-0.4.0; do
    RUSTFLAGS+=" --remap-path-prefix=$PWD/src/node115-risk-outcome-rmp/vendor/$lib=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}"
done
p=$(dirname "$(realpath "$0")")
src=research/work-items/RE-001-multisig-vec-bytes-2fb79c0/harness/Cargo.toml
case ${2:-value} in
    value) stage=RE-001-foundation-value-seq; builds=(wrapped wrappedio) ;;
    time) stage=RE-001-node115-residual-time-votes; builds=(tvi timewrap timewrapio signerio) ;;
    *) exit 2 ;;
esac
for build in "${builds[@]}"; do
    export CARGO_TARGET_DIR="$d/$build-target"
    python3 -B "research/work-items/$stage/stage.py" "$d/$build"
    lib="$d/$build/l/src/lib.rs"
    if [[ $build != tvi ]]; then
        cp "$p/values.lock" "$d/$build/Cargo.lock"
        grep '^primitive-types = { version' "$src" >>"$d/$build/l/Cargo.toml"
        echo '[patch.crates-io]' >>"$d/$build/Cargo.toml"
        grep -E '^(byteorder|primitive-types|fixed-hash|uint|hex|static_assertions|crunchy|impl-serde) = [{] path' "$src" |
            sed "s|[.][.]/[.][.]/[.][.]/[.][.]/src|$PWD/src|g" >>"$d/$build/Cargo.toml"
        python3 - "$lib" "$build" <<'END'
from pathlib import Path
import sys

path = Path(sys.argv[1])
s = path.read_text()
old = '#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]\npub struct Address(pub [u8; 20]);'
if s.count(old) != 1:
    raise ValueError('Address declaration')
s = s.replace(old, '#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]\npub struct Address(pub primitive_types::H160);')
start = s.index("impl<'de> Deserialize<'de> for Address {")
s = s[:start] + s[s.index('#[derive(', start):]
if sys.argv[2] == 'signerio':
    s = s.replace('ValueState<Address, NoVoter, Time>', 'ValueState<CSigner, NoVoter, Time>')
    s = s.replace('walk::<Address, Time>', 'walk::<CSigner, Time>')
if sys.argv[2].startswith('wrapped'):
    s = s.replace("ValueState<Validator, Address, ()>", "ValueState<Validator, User, ()>")
    key = 'User' if sys.argv[2] == 'wrapped' else 'CValidator'
    s = s.replace("walk::<Address, ()>", f"walk::<{key}, ()>")
path.write_text(s)
END
    fi
    export KEEP="$d/$build.objects"
    mkdir "$KEEP"
    if [[ $build == *io || $build == tvi ]]; then
        cat research/work-items/RE-001-i3914-reader-operands-115/keep_io.rs >>"$lib"
        sed -i '/deserialize_seq(de::IgnoredAny)/a\    let _ = std::hint::black_box((\&mut de).deserialize_map(KeepIo));' "$lib"
    fi
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' build \
        --manifest-path "$d/$build/Cargo.toml" --target x86_64-unknown-linux-gnu --offline --locked --release -j3
done
