#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-001-round-22bc500
tmp=$(mktemp -d work/slab-oid-sets.XXXXXXXX)
echo "$tmp"
if [ $# = 0 ]; then
    deps=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
else
    deps=$1
fi
cp "$packet/probe.rs" "$tmp/"
cat >"$tmp/sorts.rs" <<'RS'
pub fn sorted_ids(items: &mut [u64]){items.sort()}
RS
sed -e '/^    echo .*sorted(items/a\    cat "$packet/sorts.rs" >>"$dir/types.rs"' \
    -e 's/-Ccodegen-units=5/-Ccodegen-units=10 -Cllvm-args=-disable-licm-promotion/' \
    "$base/build.sh" >"$tmp/build.sh"
bash "$tmp/build.sh" "$deps" >"$tmp/root"
