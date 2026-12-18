#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-compact-builders-2da4e70
base=research/work-items/RE-001-node115-foundation-smallmap-content-wave5/small_map/src
sha256sum "$base/build.rs" "$base/lib.rs" research/work-items/RE-008-alt-vote-trackers/harness/Cargo.lock
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
root=${1:-$(mktemp -d work/compact-builders.XXXXXX)}
for n in 1 2; do
    if [ "$#" = 0 ]; then bash "$p/build.sh" "$root/$n" >&2; fi
    python3 -B "$p/compact.py" "$root/$n" > "$root/$n.log"
done
cmp "$root/1.log" "$root/2.log"
cat "$root/1.log"
echo 'Two builds agree.'
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
