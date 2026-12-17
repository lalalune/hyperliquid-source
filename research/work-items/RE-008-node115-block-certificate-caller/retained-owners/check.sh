set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
sha256sum "$c"/{src,tests}/owners.rs
python3 -B "$d/owners.py"
bash "$d/../retained-proof/check.sh" >work/i3926-proof-check
grep -E '^rustc |^cargo |^host:|^LLVM|^GNU|^test result|hl-node$|reachable instructions|Cargo.lock' work/i3926-proof-check
