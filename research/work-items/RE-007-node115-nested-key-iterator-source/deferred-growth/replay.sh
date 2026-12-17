set -euo pipefail
here=$(dirname "$0")
q=$here/../dispatch-drain
s=src/node115-oracle-nested-keys/src
mkdir "$1"
rustc -V
python3 -V
sha256sum "$s"/{lib,native_filter,dispatch}.rs "$q"/{check.py,probe.rs} "$q"/../collector-growth/check.py tools/re007_oracle_sum_115.py
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$s/lib.rs" -O -o "$1/libkeys.rlib"
rustc --edition=2024 "$q/probe.rs" --extern node115_oracle_nested_keys="$1/libkeys.rlib" -O -o "$1/probe"
python3 -B "$here/trace.py" "$1/probe"
