set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
sha256sum "$s"/src/{retained,owners}.rs "$s"/tests/parent_unwind.rs "$s"/Cargo.lock
mkdir -p work
rustc -Vv
cargo -V
python3 -B "$q/pads.py"
bash "$q/../tree-release/check.sh" >work/i3926-parent
grep -E '^(test result|placed|7936|2160|1596)|hl-node$|page releases|maps' work/i3926-parent
