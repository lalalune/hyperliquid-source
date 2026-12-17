set -euo pipefail
q=$(dirname "$0")
n=artifacts/node/115/hl-node
echo "RE-011 #3918 #115 bash $q/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n"
rustc --version
cargo --version
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0+(37c5dd0|46df360|38d2790|3c11570|3c4a9b0|469f430|3c06980|3c059f0|46deb90)\.'
readelf -rW "$n" | grep -E '^0+(64e9558|64e4ee8|64e9600|64e9620) '
for r in 469f430:469f80f 37c5dd0:37c5ff4 46df360:46df5b8; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
bash "$q/check.sh"
bash "$q/../spot-staged-book-reads/check.sh"
bash "$q/../spot-member-order/check.sh"
bash "$q/../spot-pair-selected-rows/check.sh"
bash "$q/../spot-pair-probe/check.sh"
bash "$q/../spot-reverse-probe/check.sh"
for flag in '' --release; do
    cargo test -q --locked --offline --manifest-path src/evm/Cargo.toml $flag | sed -n '/test result:/s/; finished in .*//p'
done
