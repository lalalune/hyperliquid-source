#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-001-round-22bc500
tmp=$(mktemp -d work/history-removal-sets.XXXXXXXX)
echo "$tmp"
if [ $# = 0 ]; then
    deps=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
else
    deps=$1
fi
cat >"$tmp/sorts.rs" <<'RS'
pub fn sorted_ids(items: &mut [u64]){items.sort()}
RS
for name in key row difference; do
    units=5
    if [ "$name" = row ]; then units=6; fi
    if [ "$name" = difference ]; then units=12; fi
    cp "$packet/$name.rs" "$tmp/probe.rs"
    sed -e '/^    echo .*sorted(items/a\    cat "$packet/sorts.rs" >>"$dir/types.rs"' \
        -e "s/-Ccodegen-units=5/-Ccodegen-units=$units/" \
        "$base/build.sh" >"$tmp/build.sh"
    if [ "$name" = row ]; then
        sed 's/r\[0\]/r[1]/' "$packet/row.rs" >"$tmp/second-word.rs"
        sed -i '/^    sed .*control.rs/c\    cp "$packet/second-word.rs" "$dir/control.rs"' "$tmp/build.sh"
    fi
    bash "$tmp/build.sh" "$deps" >"$tmp/$name"
done
