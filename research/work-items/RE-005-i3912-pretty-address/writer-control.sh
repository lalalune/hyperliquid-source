#!/usr/bin/env bash
# Compare the same driver and four inlining hints with the stock writer indirection.
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
cp "$d"/{build.sh,driver.rs} "$out/"
sed '/^s = "".join(lines)/,/^p.write_text(s)$/c p.write_text("".join(lines))' "$d/profile.py" >"$out/profile.py"
bash "$out/build.sh" "$out/build"
python3 -B "$d/census.py" --writer-control "$out/build"
