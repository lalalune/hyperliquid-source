#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-node115-i3927-b
d=$(mktemp -d work/i3927-b.XXXXXX)
trap 'rm -rf "$d"' EXIT
export TMPDIR="$PWD/$d"
rustc +1.95.0 --edition=2024 --crate-type lib -O -C overflow-checks=yes --emit=obj "$p/snapshot.rs" -o "$d/model.o"
rustc +1.95.0 --edition=2024 --test -O -C overflow-checks=yes "$p/snapshot.rs" -o "$d/tests"
python3 -B "$p/check.py" "$d/model.o" > "$d/log"
"$d/tests" --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/' | sed '${/^$/d;}' >> "$d/log"
diff -u "$p/offline.log" "$d/log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
