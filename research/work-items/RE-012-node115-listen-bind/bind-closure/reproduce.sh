#!/usr/bin/env bash
# Build and statically compare the diagnostic candidate. Never runs either binary.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$packet/../../../.." && pwd -P)
scratch="$repo/work/bind-closure-repro"
if [ -e "$scratch" ]; then
    echo "refusing to overwrite $scratch" >&2
    exit 2
fi
root="$scratch/root"
mkdir -p "$root/src" "$root/research/work-items"
for source in "$repo"/src/*; do
    if [ "${source##*/}" != net-utils ]; then
        ln -s "$source" "$root/src/"
    fi
done
cp -a "$repo/src/net-utils" "$root/src/net-utils"
cp -a "$repo/research/work-items/RE-012-node115-listen-bind" "$root/research/work-items/listen-bind"
cp -a "$repo/src/net-utils/vendor/tokio-1.53.1" "$root/src/tokio-diagnostic"
cp "$packet/candidate/listener.rs" "$root/src/net-utils/src/tcp/listener.rs"
cp "$packet/candidate/incoming.rs" "$root/src/net-utils/src/tcp/incoming.rs"
cp "$packet/candidate/main.rs" "$root/research/work-items/listen-bind/src/main.rs"
cp "$packet/candidate/timer.rs" "$root/research/work-items/listen-bind/src/timer.rs"
python3 - "$root" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
tokio = root / "src/tokio-diagnostic/src/net/tcp/listener.rs"
text = tokio.read_text()
needle = "        fn bind_addr(addr: SocketAddr) -> io::Result<TcpListener> {"
assert text.count(needle) == 1
tokio.write_text(text.replace(needle, "        #[inline]\n" + needle))
manifest = root / "research/work-items/listen-bind/Cargo.toml"
manifest.write_text(manifest.read_text() +
    '\n[patch.crates-io]\ntokio = { path = "../../../src/tokio-diagnostic" }\n')
PY
cargo +1.95.0 generate-lockfile --offline \
    --manifest-path "$root/research/work-items/listen-bind/Cargo.toml"
for label in a b; do
    out="$scratch/build-$label"
    inspect="$scratch/inspect-$label"
    CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps \
        cargo +1.95.0 rustc --release --locked --offline \
        --manifest-path "$root/research/work-items/listen-bind/Cargo.toml" \
        --bin listen-bind -- -Ccodegen-units=8
    python3 -B "$packet/inspect_bind.py" "$out" "$inspect" > "$scratch/inspect-$label.log"
    python3 -B "$packet/compare_bind.py" "$inspect" "$scratch/comparison-$label.json"
    python3 -B "$packet/qualify_bind.py" "$inspect" "$scratch/qualified-$label.json"
done
cmp "$scratch/inspect-a/source-object.bin" "$scratch/inspect-b/source-object.bin"
sha256sum "$scratch/inspect-a/source-object.bin" "$scratch/inspect-b/source-object.bin"
