set -eu
p=$(dirname "$0")
w=${1:?fresh work directory}
mkdir -p "$w"
q=research/work-items/RE-010-i3919-exchange-begin-block-keyset-collect
l=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
rustc +1.95.0 -Vv
python3 -V
ld -v
"$l" -flavor gnu --version
sha256sum "$q"/{verify.py,bindings.json,probe/Cargo.*,probe/*/{Cargo.toml,src/lib.rs}} "$p"/{tree.py,tree.ld,../key-drift-pair/pair.py,../key-collector/place.py,../key-builders/offline.log,../key-unwind/pads.py} src/node115-base/src/l1_map.rs
python3 -B "$p/../key-collector/place.py" "$w" >"$w/inline"
(cd "$w"; sha256sum inline)
python3 -B "$p/tree.py" "$w" "$l"
