#!/usr/bin/env bash
# From the repository root on Linux x86-64 with an empty (absent) work path.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
t=$1
sha256sum -c "$p/BUILD.sha256"
bash "$p/build.sh" "$t"
for v in twin variant no-bulk-twin no-bulk-variant batch batch2;do
    bash "$p/compile.sh" "$t" "$v"
done
for n in 1 3 4 5 8;do
    bash "$p/compile.sh" "$t" no-bulk-twin "$n"
done
bash "$p/outlined.sh" "$t"
bash "$p/controller.sh" "$t"
bash "$p/compile.sh" "$t" baseline 2 donor
bash "$p/compile.sh" "$t" baseline 2 gc
cmp "$t"/baseline-gc/{plain,unused}
cmp "$t"/{baseline/ordinary,baseline-gc/ordinary}
printf 'Passed clean compile and static link controls\n'
