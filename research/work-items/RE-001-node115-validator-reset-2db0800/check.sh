#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-validator-reset-2db0800
v=research/work-items/RE-001-node115-alt-vote-maps
out=${1:-$(mktemp -d work/vote-reset.XXXXXX)}
sha256sum "$v"/{Cargo.lock,Cargo.toml,src/lib.rs,src/l1_map.rs,src/bin/*.rs} \
    research/work-items/RE-001-node115-alt-vote-ordering/src/action.rs "$p/reset.rs"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
for i in 1 2; do
    if [ "$#" = 0 ]; then bash "$p/build.sh" "$out/$i" >&2; fi
    python3 -B "$p/check.py" "$out/$i" >"$out/$i.log"
done
cmp "$out/1.log" "$out/2.log"
cat "$out/1.log"
echo 'Two clean builds agree.'
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
