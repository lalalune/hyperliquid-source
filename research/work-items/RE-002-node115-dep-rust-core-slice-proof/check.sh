#!/bin/sh
set -eu
p=$(dirname "$0")
mkdir -p work
d=$(mktemp -d work/slice115.XXXXXX)
python3 "$p/verify.py" > "$d/replay"
rustc +1.95.0 --edition=2021 --test "$p/range.rs" -o "$d/range"
"$d/range" --quiet > "$d/test"
grep "^test result:" "$d/test" | sed "s/; finished in .*//" >> "$d/replay"
diff -u "$p/offline.txt" "$d/replay"
(cd "$p" && sha256sum -c MANIFEST.sha256)
