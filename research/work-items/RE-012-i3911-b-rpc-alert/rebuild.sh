#!/usr/bin/env bash
# From the repository root. Link but never execute the retained roots.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-rpc-alert
mkdir -p work
out=$(mktemp -d "$PWD/work/rpc-alert.XXXXXX")
echo "$out"
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build"
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$p/Cargo.toml" -- \
    -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
python3 -B "$p/verify.py" "$CARGO_TARGET_DIR/release/heap-poll" "$out"
# The channel change moves linked helpers. Keep the original raw comparison
# in this packet and check all three complete files from the current link.
(cd "$out" && sha256sum -c "$OLDPWD/$p/after-recv.sha256")

mv "$CARGO_TARGET_DIR/release/heap-poll" "$out/reporting-poll"
# Same roots and codegen settings, retaining the non-reporting features.
mkdir -p "$out/control/src"
cp "$p/src/main.rs" "$out/control/src/"
sed 's/, "tcp-reports"//' "$p/Cargo.toml" > "$out/control/Cargo.toml"
cargo +1.95.0 generate-lockfile --offline --manifest-path "$out/control/Cargo.toml"
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$out/control/Cargo.toml" -- \
    -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
python3 -B - "$p" "$CARGO_TARGET_DIR/release/heap-poll" <<'PY'
import runpy
import sys
from pathlib import Path
p, path = map(Path, sys.argv[1:])
v = runpy.run_path(str(p / 'verify.py'))
im = v['Image'](path)
rows = v['elf']['symtab'](im.data, im.secs)
symbols = {a: n for n, k, _, a, size in rows if k == 2 and size}
start, = [a for a, n in symbols.items() if '10read_bytes28_' in n and 'drop_in_place' not in n]
body = im.read(start, im.fdes[start]['end'] - start)
v['require'](not any('11Compression6record' in n for n in symbols.values()), 'observer retained')
print('without tcp-reports', hex(start), len(body), v['digest'](body))
v['require'](v['digest'](body) == '28b50b8ea67c52a3e6882b0e98075292b3c86885c78ce43cd2f5dc23f5ef27e9',
             'non-reporting control changed')
PY
