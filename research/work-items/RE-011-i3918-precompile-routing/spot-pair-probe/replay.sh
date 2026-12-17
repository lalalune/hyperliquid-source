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
readelf -wf "$n" | grep -E 'pc=0+(3c11570|3c087b0|3c06980|46aa570|3c4a9b0|3ed2280)\.'
for r in 3c1169e:3c1175a 3c08825:3c088bc 3c06a11:3c06aaa 46aa644:46aa6d8 3c4aa74:3c4ab4b 3ed2280:3ed2374; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
sha256sum "$q/../spot-reverse-probe/vectors.py"
bash "$q/../spot-reverse-probe/check.sh"
bash "$q/check.sh"
for flag in '' --release; do
    cargo test -q --locked --offline --manifest-path src/evm/Cargo.toml $flag | sed -n '/test result:/s/; finished in .*//p'
done
