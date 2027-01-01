#!/usr/bin/env bash
# Run from the repository root. Save the post-ThinLTO objects before linking.
set -euo pipefail
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || { [ "$#" -eq 3 ] && [ "$3" != selected ] && [ "$3" != control ] && [ "$3" != direct ] && [ "$3" != tests ]; }; then
    echo "usage: $0 <arg1> <arg2> [selected|control|direct|tests]" >&2
    exit 2
fi
p=research/work-items/RE-001-foundation-rate-vote-split
d=$1/occurrences/release/deps
h=$1/base/release/deps
out=$2
mkdir "$out"
case ${3:-selected} in
    selected) args=() ;;
    control) args=(--cfg branch_control) ;;
    direct) args=(--cfg direct_control) ;;
    tests) args=(--test) ;;
    *) exit 2 ;;
esac
one() {
    local files=("$1"/lib"$2"-*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 2
    echo "${files[0]}"
}
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
       -C llvm-args=-threads=1 -C save-temps --out-dir "$out"
       -L "dependency=$d" -L "dependency=$out" -L "dependency=$h"
       --extern "node115_base=$(one "$h" node115_base)")
rustc +1.95.0 --crate-name votes --crate-type rlib -C embed-bitcode=yes \
    -C relocation-model=pic "${flags[@]}" "$p/votes.rs"
rustc +1.95.0 --crate-name split -C lto=thin "${flags[@]}" "${args[@]}" \
    --extern "votes=$out/libvotes.rlib" \
    --extern "tikv_jemallocator=$(one "$d" tikv_jemallocator)" "$p/split.rs"
if [ "${3:-}" = tests ]; then
    "$out/split" --test-threads=1
else
    "$out/split"
    echo "Expiration boundary smoke test passed"
fi
