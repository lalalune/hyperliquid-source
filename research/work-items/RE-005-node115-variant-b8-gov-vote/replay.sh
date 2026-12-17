#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
p=$(dirname "$0")
b=artifacts/node/115/hl-node
w=work/3912/b8
mkdir -p "$w"
echo 'RE-005 #3912 / bash research/work-items/RE-005-node115-variant-b8-gov-vote/replay.sh'
sha256sum "$b"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
uname -sm
rustc --version
objdump --version | sed -n 1p
echo 'Before: target references and dispatcher inventory'
base=618e53e96b160930253c074b1b928e08c65ece08
git grep -i 44f5790 "$base" -- research src tools
grep '^50[[:space:]]' research/work-items/action-wire-variant-dispatch-crosswalk-115/crosswalk.tsv
echo 'After: linked VAs / method and handoff'
grep -E '^0x(36c3180|44f5790|46e5ab0|442fe20)\s' work/index/node-115-fde.tsv
readelf -SW "$b" | grep -E '\.(rodata|text) '
od -An -tx1 -j $((0x79b1e8)) -N4 "$b"
readelf -rW "$b" | grep -E '^0*64e8e38 '
for range in 36c3180:36c31c6 36c33b2:36c3430 44f5790:44f58df 46e5ab0:46e5ad1; do
    objdump -d -Mintel --insn-width=10 --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" |
        grep -E '^ +[[:xdigit:]]+:'
done
grep '0x442fe20' research/work-items/action-wire-signing-digest-115/layouts.tsv
grep -E '^(147|21|96|144|126)\s' research/work-items/action-wire-error-display-115/arms.tsv
build() { rustc --test --edition 2021 -O -Dwarnings "$1" -o "$w/check"; }
build "$p/check.rs"
"$w/check" --test-threads=1
for edit in 's/24\] \& 1/24] \& 2/' 's/16\.\.24\] != payload\[64\.\.72/16..23] != payload[64..71/' 's/reply\[0\] == 1/reply[0] != 0/'; do
    echo "Mutation $edit"
    sed "$edit" "$p/check.rs" > "$w/mutant.rs"
    build "$w/mutant.rs"
    rc=0
    "$w/check" --test-threads=1 > "$w/result" 2>&1 || rc=$?
    test "$rc" = 101
    grep -E '^test .* FAILED$' "$w/result"
    grep -E '^test result: FAILED.*1 passed; 1 failed' "$w/result"
done
