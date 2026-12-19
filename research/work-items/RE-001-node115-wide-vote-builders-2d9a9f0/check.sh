#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-wide-vote-builders-2d9a9f0
sha256sum research/work-items/RE-001-node115-alt-vote-ordering/{base-types/src/lib.rs,src/action.rs} research/work-items/RE-001-node115-alt-vote-maps/src/l1_map.rs research/work-items/RE-001-node115-spot-orders-27f5810/Cargo.lock
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
root=${1:-$(mktemp -d work/wide-vote-builders.XXXXXX)}
for n in 1 2; do
    if [ "$#" = 0 ]; then bash "$p/build.sh" "$root/$n" >&2; fi
    python3 -B "$p/wide.py" "$root/$n" > "$root/$n.log"
done
cmp "$root/1.log" "$root/2.log"
cat "$root/1.log"
echo 'Two builds agree.'
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
