#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-001-round-22bc500
tmp=$(mktemp -d work/filtered-sets.XXXXXXXX)
echo "$tmp"
if [ $# = 0 ]; then
    deps=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
else
    deps=$1
fi
for stem in probe signers; do
    dir=$tmp/$stem
    mkdir "$dir"
    cp "$packet/$stem.rs" "$dir/probe.rs"
    cat >"$dir/ip.rs" <<'RS'
pub fn sorted_ips(items: &[Ipv4Addr])->std::collections::BTreeSet<Ipv4Addr>{items.iter().copied().collect()}
pub fn sorted_node(items: &[NodeIp])->std::collections::BTreeSet<NodeIp>{items.iter().copied().collect()}
RS
    sed -e '/^    echo .*sorted(items/a\    cat "$packet/ip.rs" >>"$dir/types.rs"' \
        -e 's@^    sed .*sort/d.*@    sed "/filter_map/c\\\\        .copied()" "$dir/probe.rs" >"$dir/control.rs"@' \
        "$base/build.sh" >"$dir/build.sh"
    bash "$dir/build.sh" "$deps" >"$dir/root"
done
