# SPDX-License-Identifier: MIT
set -eu
d=$(dirname "$0")
mkdir -p work
for j in 1 2; do
    rustc --edition 2024 -O --emit=obj "$d/row11359.rs" -o work/guards11359-$j.o
done
cmp work/guards11359-{1,2}.o
python3 -B "$d/guards.py" work/guards11359-1.o
