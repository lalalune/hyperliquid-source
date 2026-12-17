set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$q/driver.rs" "$s"/src/{owners,retained}.rs "$s"/Cargo.lock
rustc -Vv
cargo -V
python3 -B "$q/edges.py"
bash "$q/../parent-unwind/check.sh" >work/i3926-owner-base
grep -E '^(test result|placed|7936|1596|90 maps|corrupt pad)' work/i3926-owner-base
grep -E '^(adapt |drop_in_place |2160)' work/i3926-val
grep -E '^(certificate adapter|owner pair|FDE)' work/i3926-verified
bash "$q/run.sh"
sha256sum artifacts/node/115/hl-node
