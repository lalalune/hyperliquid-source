set -eu
p=$(dirname "$0")
q=research/work-items/RE-001-node115-alloc-keyset-filter-collect
r=research/work-items/RE-010-i3919-exchange-begin-block-keyset-collect
rustc +1.95.0 -Vv
python3 -V
sha256sum "$q"/{build.py,bodies.json,probe/Cargo.*,probe/src/*.rs} "$r"/{verify.py,bindings.json,probe/Cargo.*,probe/*/{Cargo.toml,src/lib.rs}} "$p"/{build.sh,compare.py,../key-unwind/pads.py,../key-vector/{build.sh,place.py},../key-collector/place.py} src/node115-base/src/l1_map.rs
(cd "$1" && sha256sum vector inline)
python3 -B "$p/compare.py" "$1"
