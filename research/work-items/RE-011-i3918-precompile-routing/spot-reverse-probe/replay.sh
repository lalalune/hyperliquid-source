set -euo pipefail
q=$(dirname "$0")
n=artifacts/node/115/hl-node
echo "RE-011 #115 bash $q/replay.sh"
sha256sum "$n" src/evm/{src/precompiles.rs,tests/spot_dense.rs,Cargo.lock}
rustc --version
cargo --version
python3 --version
python3 -c 'import capstone; print(capstone.__version__)'
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0+(3c11570|3c087b0|3c06980|47172c0|45927a0|3ed2180)\.'
for r in 3c11610:3c11699 3c087be:3c08825 3c069a9:3c06a11 47172c0:4717433 45927a0:4592977 3ed2180:3ed2274; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
bash "$q/check.sh"
for flag in '' --release; do
    cargo test -q --locked --offline --manifest-path src/evm/Cargo.toml $flag | sed -n '/test result:/s/; finished in .*//p'
done
