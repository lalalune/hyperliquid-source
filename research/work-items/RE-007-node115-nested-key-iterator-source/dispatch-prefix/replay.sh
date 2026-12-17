set -euo pipefail
q=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
mkdir "$1"
rustc -V
python3 -V
sha256sum "$s"/{lib,native_filter}.rs "$q"/{check.py,probe.rs} "$q"/../collector-growth/check.py tools/re007_oracle_sum_115.py
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$s/lib.rs" -O -o "$1/libkeys.rlib"
rustc --edition=2024 "$q/probe.rs" --extern node115_oracle_nested_keys="$1/libkeys.rlib" -O -o "$1/probe"
python3 -B "$q/check.py" "$1/probe"
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep -E '^000000000(64df4a0|64dfb50|64e5c18|64ee178) '
objdump -d --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node
