#!/usr/bin/env bash
# Rebuild the meta refresh loop model and each control, compare with node #115 0x2a6a7e0.
# Needs rustc 1.95.0 and the locked crates (cargo +1.95.0 fetch --locked in harness/).
# No captured code is executed. Output is the raw log kept as offline.log.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "node $(sha256sum "$root/artifacts/node/115/hl-node" | cut -d' ' -f1)"
echo "rustc $(rustc +1.95.0 --version)"
for v in final query_before_sleep arc_new_inside_store scope_inline_never nounwind_drops async_fn \
         impl_future_query match_sleep cgu256 diag_no_branch_fold; do
    rm -rf "$work/h"
    cp -r "$here/harness" "$work/h"
    sed -i "s#../../../../../src/net-utils#$root/src/net-utils#" "$work/h/myinner/Cargo.toml"
    python3 "$here/variants.py" "$work/h" "$v"
    (cd "$work/h" && CARGO_TARGET_DIR="$work/t" cargo +1.95.0 build --release --offline --locked -q 2>/dev/null)
    sym=9meta_loop28_
    [ "$v" = async_fn ] && sym=14meta_loop_body28_
    echo "== $v"
    python3 "$here/compare.py" 0x2a6a7e0 0x2a6ab14 "$work/t/release/mybin" "$sym" "$work/$v.diff"
    if [ "$v" = final ] || [ "$v" = diag_no_branch_fold ]; then cat "$work/$v.diff"; fi
done
