#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Six faults in the Rust code; each must fail the test. Run from the repository root.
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
C=src/exchange/src/perp_caps.rs D=src/hl-node/src/http_server/deployed_dexs.rs
fault $C '(cap as f64 * 0.9) as i64' '(cap as f64 * 0.95) as i64' "another part of the cap"
fault $C 'v > threshold(cap)' 'v >= threshold(cap)' "an asset at nine tenths"
fault $C 'is_none_or(|v| v > total)' 'is_none_or(|v| v >= total)' "a DEX at nine tenths"
fault $C 'px < 0 || px' 'px' "a price of 2^63"
fault $C 'PerpAsset(self.pdi * 10_000 + local as u64)' 'PerpAsset(10_000 + local as u64)' "the assets of the first DEX"
fault $D 'lanes[1].values[0]' 'lanes[0].values[0]' "another lane of the price row"
exit $status
