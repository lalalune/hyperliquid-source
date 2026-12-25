#!/usr/bin/env bash
# Build the stale literal and a shifted coordinate in a separate scratch fixture.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=${1:?fresh directory under work}
mkdir "$d"
d=$(cd "$d" && pwd)
f=research/work-items/RE-009-node115-db-shard-guards
mkdir -p "$d/$f"
ln -s "$PWD/src" "$d/src"
cp "$f"/{Cargo.toml,home.rs,roots.rs} "$d/$f/"
python3 -B - "$d/$f/roots.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
before, guard = path.read_text().split('fn check_db_home_core')
if guard.count('db_bundle in path: ') != 1:
    raise ValueError('core guard changed')
path.write_text(before + 'fn check_db_home_core' + guard.replace('db_bundle in path: ', 'db_bundle '))
PY
cd "$d"
bash "$p/build.sh" "$d/build" 84
python3 -B "$p/extract_bundle.py" "$d/build/objects" > "$d/control.json"
