set -euo pipefail
p=$(dirname "$0")
w=work/ex-operand
mkdir -p "$w"
rustc -Vv
python3 -V
nm --version | head -1
sha256sum "$p"/{check.sh,trace.py,notional.rs} tools/bole_rate115.py
for build in a b; do
    rustc --edition=2021 -O "$p/notional.rs" -o "$w/$build"
done
cmp "$w/a" "$w/b"
sha256sum "$w"/{a,b}
python3 -B "$p/trace.py" "$w/a" "$p/notional.rs"
