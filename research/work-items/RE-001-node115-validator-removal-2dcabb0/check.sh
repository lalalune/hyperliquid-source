#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-validator-removal-2dcabb0
m=research/work-items/RE-001-node115-alt-vote-maps
rustc +1.95.0 -vV
python3 -c 'import elftools, capstone, platform; print(platform.python_version(), "pyelftools", elftools.__version__, "capstone", capstone.__version__)'
sha256sum "$m"/Cargo.{toml,lock} "$m"/src/{lib,l1_map}.rs "$m"/src/bin/*.rs \
    research/work-items/RE-001-node115-alt-vote-ordering/src/action.rs "$p/tracker.rs"
log=$(mktemp -d work/validator-check.XXXXXX)
python3 "$p/compare_vote.py" "$1" > "$log/one"
python3 "$p/compare_vote.py" "$2" > "$log/two"
cmp "$log/one" "$log/two"
cat "$log/one"
echo 'Two builds agree.'
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
