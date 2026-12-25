#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Four faults in hl-node; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test refused_writer_replies"
F=src/hl-node/src/http_server/refused_writers.rs
fault() {
    local from=$1 to=$2 name=$3
    cp "$F" "$F.orig" || exit 2
    python3 - "$F" "$from" "$to" <<'PY' || { mv "$F.orig" "$F"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$F.orig" "$F"
    touch "$F"
}
status=0
fault "abstraction(0, 0, 0)" "abstraction(1, 0, 0)" "account class 1 instead of 0"
fault "InfoRequest::UserDexAbstraction { .. } => \"null\"" "InfoRequest::UserDexAbstraction { .. } => \"false\"" "userDexAbstraction false instead of null"
fault "| InfoRequest::SubAccounts { dex, .. } => dex_name_refused(&[], dex)," "| InfoRequest::SubAccounts { dex, .. } => !dex_name_refused(&[], dex)," "DEX refusal inverted"
fault "perp_coin_refused(&snapshot, coin)" "!snapshot.perp_dexs.is_empty() && coin.is_empty()" "unlisted coin accepted"
exit $status
