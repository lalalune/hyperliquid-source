#!/usr/bin/env bash
# Run from the repository root. Cargo builds the probe. The ELF files are only read.
set -euo pipefail
evidence=$(dirname "$0")
previous=research/work-items/RE-009-i3910-decode-reference
sha256sum --quiet --check "$evidence/PINNED.sha256"
control=${1:-}
case "$control" in
    ""|2|3|4|5|6|7|8|9|10|12|16|24) ;;
    *) echo "unknown control" >&2; exit 1 ;;
esac
mkdir -p work
stage=$(mktemp -d work/decode-followup.XXXXXXXX)
echo "Probe source and target directory in $stage"
mkdir "$stage/probe"
cp "$previous"/{Cargo.toml,Cargo.lock,admission.rs,driver.rs,tags.rs} "$stage/probe/"
python3 -B - "$previous/probe.rs" "$stage/probe/probe.rs" <<'PY'
import hashlib
from pathlib import Path
import sys

probe = Path(sys.argv[1]).read_text().split("// Keep the item release boundary")[0]
probe = "#![forbid(unsafe_code)]\n" + probe.replace("Vec<Item<ReceiptWire>>", "Vec<ReceiptWire>")
probe += "use node115_archive_block::wire::SystemTxWire;\n"
probe = probe.replace("type Inner = UniqueMap<Input, Output>;", """type Inner = UniqueMap<Input, Output>;
        black_box(drop_in_place::<ReceiptWire> as *const ());
        black_box(drop_in_place::<node115_archive_block::transaction::TransactionWire> as *const ());""")
if hashlib.sha256(probe.encode()).hexdigest() != "1d8af36095c3ce490b545230785b48c296794e7641f62f4df4a77f8d020927ea":
    raise ValueError("staged source changed")
Path(sys.argv[2]).write_text(probe)
PY

if [[ -n "$control" ]]; then
    sed -i "s/^codegen-units = 2$/codegen-units = $control/" "$stage/probe/Cargo.toml"
fi
export CARGO_TARGET_DIR="$PWD/$stage/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1 -Clink-arg=-Wl,--emit-relocs"
for dir in src/node115-db/vendor/serde{,_core}-1.0.228 src/node-runtime/vendor/rmp-serde-1.3.0; do
    v=${dir##*/}
    RUSTFLAGS+=" --remap-path-prefix=$PWD/$dir=/home/ubuntu/hl/code_Mainnet/z_vendor/${v%-*}"
done
cargo +1.95.0 build --manifest-path "$stage/probe/Cargo.toml" --release --locked --offline -j1 --target x86_64-unknown-linux-gnu
release="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
if [[ -n "$control" ]]; then
    python3 -B "$evidence/sensitivity.py" "wire$control=$release"
else
    python3 -B "$evidence/replay.py" --built "$release"
fi
