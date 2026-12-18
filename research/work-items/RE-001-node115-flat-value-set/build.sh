#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-001-round-22bc500
tmp=$(mktemp -d work/flat-value-set.XXXXXXXX)
echo "$tmp"
if [ $# = 0 ]; then
    deps=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
else
    deps=$1
fi
cp "$packet/probe.rs" "$tmp/"
cat >"$tmp/sorts.rs" <<'RS'
pub fn sorted_hashes(items: &[[u8;32]])->std::collections::BTreeSet<[u8;32]>{items.iter().copied().collect()}
RS
sed '/^    echo .*sorted(items/a\    cat "$packet/sorts.rs" >>"$dir/types.rs"' \
    "$base/build.sh" >"$tmp/build.sh"
bash "$tmp/build.sh" "$deps" >"$tmp/root"
