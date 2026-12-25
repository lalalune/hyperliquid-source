set -eu
p=$(dirname "$0")
s=src/node115-bridge-request-abi
w=work/bridge-collector-return
mkdir -p "$w"
rustc +1.95.0 -Vv
python3 -V
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,src/lib.rs,src/invalidation.rs,src/word_layout.rs,src/words.rs} "$p/../encoder-leaf-words/replay.py" tools/x86_115.py research/work-items/RE-011-node115-bridge-request-abi-emulation/verify.py
f=src/node115-bridge-word-flatten
sha256sum "$f"/{Cargo.lock,src/lib.rs} "$p/../encoder-nested-sequences/offline.log"
for opt in 0 3; do
    rustc +1.95.0 --edition 2021 -C opt-level=$opt --crate-name node115_bridge_request_abi --crate-type rlib "$s/src/lib.rs" -o "$w/libabi.rlib"
    rustc +1.95.0 --edition 2021 -C opt-level=$opt --crate-name flatten --crate-type rlib "$f/src/lib.rs" -o "$w/libflatten.rlib"
    rustc +1.95.0 --edition 2021 -C opt-level=$opt --extern flatten="$w/libflatten.rlib" --extern node115_bridge_request_abi="$w/libabi.rlib" "$p/probe.rs" -o "$w/probe$opt"
done
python3 -B "$p/check.py" "$w/probe0" "$w/probe3"
