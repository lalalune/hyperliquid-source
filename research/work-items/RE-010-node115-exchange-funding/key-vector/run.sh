set -euo pipefail
p=$(dirname "$0")
q=research/work-items/RE-001-node115-alloc-keyset-filter-collect
rustc +1.95.0 -Vv
python3 -V
sha256sum "$q"/{build.py,bodies.json,probe/Cargo.*,probe/src/*.rs} "$p"/{../long-key-sort/compare.py,../read-frontier/probe.py} research/work-items/{RE-001-node115-foundation-vecdeque-insert-variants/build.py,RE-010-node115-exchange-transitions/periodic.py} tools/{bole_rate115,funding_rate115}.py src/node115-base/src/l1_map.rs
objdump -d artifacts/node/115/hl-node --start-address=0x63f0a50 --stop-address=0x63f0a56 | grep '_Unwind_Resume@plt>:'
python3 -B "$p/place.py" "$1"
python3 -B "$p/vector.py"
