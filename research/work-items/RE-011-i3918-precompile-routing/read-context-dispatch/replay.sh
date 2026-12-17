set -euo pipefail
q=$(dirname "$0")
n=artifacts/node/115/hl-node
echo "RE-011 #3918 #115 bash $q/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n"
rustc --version
cargo --version
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0+(38be030|38e35f0|38e3b40)\.'
readelf -rW "$n" | grep -E "^0+(64dfb50|646e618|646e638|64e4e90) "
objdump -s --start-address=0x646e600 --stop-address=0x646e640 "$n"
for r in 38be030:38be494 38e35f0:38e3b36 38e3b40:38e3ced; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
bash "$q/check.sh"
bash "$q/../spot-null-root/check.sh"
bash "$q/../spot-staged-book-reads/check.sh"
bash "$q/../spot-member-order/check.sh"
bash "$q/../spot-pair-selected-rows/check.sh"
bash "$q/../spot-pair-probe/check.sh"
bash "$q/../spot-reverse-probe/check.sh"
for flag in '' --release; do
    cargo test -q --locked --offline --manifest-path src/evm/Cargo.toml $flag | sed -n '/test result:/s/; finished in .*//p'
done
