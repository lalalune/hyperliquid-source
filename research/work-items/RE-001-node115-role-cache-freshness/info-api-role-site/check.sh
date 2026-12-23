#!/bin/bash
set -eu
d=$(dirname "$0")
w=work/role-site
mkdir -p "$w"/{debug,release}
for mode in debug release; do
    opt=0
    if [ "$mode" = release ]; then opt=3; fi
    rustc +1.95.0 --edition=2021 -C opt-level=$opt --emit=obj,link --out-dir "$w/$mode" "$d/site.rs"
done
sed 's/line: site.line/line: site.column/' "$d/site.rs" > "$w/column.rs"
rustc +1.95.0 --edition=2021 -O "$w/column.rs" -o "$w/column"
python3 "$d/check.py"
