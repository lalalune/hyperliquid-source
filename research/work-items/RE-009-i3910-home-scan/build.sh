#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
p=research/work-items/RE-009-node115-checkpoint-scan-errors
case "$1" in a|b) ;; *) exit 2;; esac
case "$2" in scan|exact) ;; *) exit 2;; esac
t=$PWD/work/checkpoint13-$2-$1
mkdir "$t" "$t/objects"
cp "$p"/Cargo.lock "$t/"
sed -e 's|../RE-009-node115-checkpoint-home-selection|../../research/work-items/RE-009-node115-checkpoint-home-selection|' \
    -e 's|../../../src|../../src|' "$p/Cargo.toml" >"$t/Cargo.toml"
cp "$d"/{scan,paths}.rs "$t/"
if [ "$2" = exact ]; then
    python3 - "$t/scan.rs" <<'END'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text().replace('#[inline(never)]\nfn scan', '#[inline(always)]\nfn scan')
s = s[:s.index('    black_box(scan as')] + """    black_box(exact as fn(&Home, u64) -> Option<(String, u64)>);
}

""" + s[s.index('#[inline]\nfn complete'):]
p.write_text(s.replace('db_home::DbHome, ', '').replace('fs, hint::black_box, path::Path', 'hint::black_box'))
END
fi
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --manifest-path "$t/Cargo.toml" --locked --offline --release
python3 - "$t" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
for path in (root/'target/release/deps').glob('checkpoint_scan-*.rcgu.o'):
    if path.read_bytes().startswith(b'\x7fELF'):
        (root/'objects'/path.name).symlink_to(path)
PY
