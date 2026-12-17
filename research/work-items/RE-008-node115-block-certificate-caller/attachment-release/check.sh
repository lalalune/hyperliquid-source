set -eu
p=$(dirname "$0")
mkdir -p work
rustc -Vv
readelf --version | head -1
objcopy --version | head -1
sha256sum "$p/attachment.rs"
python3 -B "$p/compare.py"
bash "$p/../retained-owners/check.sh" >work/i3926-owner-log
grep -E '^test result|hl-node$|Cargo.lock' work/i3926-owner-log
