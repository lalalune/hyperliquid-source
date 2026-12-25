#!/usr/bin/env bash
# From the checkout root. No node or probe execution.
set -euo pipefail
case "${1:-}" in a|b|negative) ;; *) echo 'usage: bash build.sh a|b|negative' >&2; exit 2 ;; esac
p=research/work-items/RE-009-i3910-save-reference
here=$(dirname "$0")
d="$PWD/work/writer-followup-$1"
mkdir -p work
mkdir "$d"
export CARGO_TARGET_DIR="$d/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1 RUSTFLAGS='-C save-temps'
unset CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
python3 -B research/work-items/RE-009-i3910-load-reference/restore_inputs.py "$d"
python3 -B research/work-items/RE-009-i3910-load-reference/scan_inputs.py "$d/stage"
python3 -B "$p/inputs.py" "$d"
build_probe() {
    local name="$1" crate="$2" bin="$3" units="$4"
    local out="$d/$name"
    mkdir "$out"
    cargo +1.95.0 rustc --offline --locked --release --manifest-path "$crate/Cargo.toml" \
        --bin "$bin" -- -Ccodegen-units="$units" "-Clink-arg=-Wl,-Map=$out/link.map" "${@:5}"
    cp "$CARGO_TARGET_DIR/release/$bin" "$out/probe"
    # The linker map includes dependency objects whose long names rustc
    # shortens to a hash; globbing the binary crate's prefix omits them.
    # Include every emitted CGU for this binary as well. LLD omits
    # objects whose only linked contribution is a pooled literal.
    python3 -B - "$out" "$CARGO_TARGET_DIR/release/$bin" <<'PY'
from pathlib import Path
import re
import sys
out = Path(sys.argv[1])
binary = Path(sys.argv[2])
deps = binary.parent/'deps'
tag, = (p.name for p in deps.glob(binary.name.replace('-', '_')+'-*') if p.samefile(binary))
objects = sorted(set(deps.glob(tag+'.*.rcgu.o')) | {Path(m[1]) for line in (out/'link.map').read_text().splitlines()
                  if (m := re.search(r'\s(/\S+\.rcgu\.o):\(', line))})
if not objects or any(not p.is_file() for p in objects):
    raise ValueError('missing linker inputs')
for index, path in enumerate(objects):
    (out/f'linked.{index:04}.o').symlink_to(path)
print(out.name, len(objects), 'post-LTO objects')
PY
    sha256sum "$out/probe"
}
python3 -B "$here/retain.py" "$d/app" "$1"
cargo +1.95.0 update --offline --manifest-path "$d/app/Cargo.toml" -p rmp --precise 0.8.15
(cd "$d/app" && echo '9fd8d045749233ead503a65c01b1b3e765d1a29320a0368a4e46951e4f678fda  Cargo.lock' | sha256sum -c -)
sha256sum "$d/app"/{Cargo.toml,Cargo.lock,db/src/db_home.rs}
build_probe save "$d/app" copy-evm 5
