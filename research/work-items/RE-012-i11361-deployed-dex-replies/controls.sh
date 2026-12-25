#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Seven faults in the Rust code; each must fail a test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml --lib deployment_tests::info"
fault() {
    local file=$1 from=$2 to=$3 name=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new, 1))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
D=src/hl-node/src/http_server/deployed_dexs.rs R=src/hl-node/src/http_server/refused_writers.rs S=src/hl-node/src/http_server.rs
fault $D 'wire_amount(limits.oi_sz_cap_per_perp as f64)' 'wire_amount(usd(limits.oi_sz_cap_per_perp))' "a divided size cap"
fault $D 'by_coin(slot, caps).into_iter().collect()' 'caps.flat_map(|cap| by_coin(slot, std::iter::once(cap))).collect()' "caps in the order of the assets"
fault $D '.filter(|_| same_dex)' '.filter(|_| same_dex || true)' "the name of an asset of another DEX"
fault $D 'std::iter::once(None).chain(created.map(row))' 'created.map(row)' "no row for Main"
fault $R 'let dexs = deployed_dexs::names(deployment);' 'let dexs = Vec::new();' "a created DEX refused as unknown"
fault $R 'snapshot.perp_dex_coins = deployed_dexs::coins(deployment);' '' "a coin of a created DEX refused"
fault $S 'InfoRequest::AllPerpMetas if has_deployed =>' 'InfoRequest::AllPerpMetas if has_deployed && false =>' "allPerpMetas with Main alone"
exit $status
