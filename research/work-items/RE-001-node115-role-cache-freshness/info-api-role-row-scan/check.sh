set -eu
q=$(dirname "$0")
mkdir -p work/mi-row-scan
rustc +1.95.0 -Vv
readelf --version | head -1
rustc +1.95.0 --edition 2021 "$q/scan.rs" -o work/mi-row-scan/debug
rustc +1.95.0 --edition 2021 -O "$q/scan.rs" -o work/mi-row-scan/release
python3 "$q/check.py" work/mi-row-scan/debug work/mi-row-scan/release
