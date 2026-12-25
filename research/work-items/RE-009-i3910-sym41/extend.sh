#!/usr/bin/env bash
set -euo pipefail
export packet=$(cd "$(dirname "$0")" && pwd)
test -d "$1/target/release/deps"
export base=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 TMPDIR="$base"
export CARGO_TARGET_DIR="$base/target"
deps="$CARGO_TARGET_DIR/release/deps"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$deps")
for pkg in serde rmp_serde ruint; do
    libs=("$deps"/lib"$pkg"-*.rlib)
    test "${#libs[@]}" -eq 1
    args+=(--extern "$pkg=${libs[0]}")
done
trial() {
    export role=$1 objects="$base/$1"
    shift
    echo "$role" "$@"
    rustc +1.95.0 "$packet/harness/lib.rs" -Cembed-bitcode=yes --crate-name storage_visitors \
        --crate-type rlib "${args[@]}" "$@" -o "$base/libstorage_visitors.rlib"
    rustc +1.95.0 "$packet/harness/main.rs" -Clto=thin --extern storage_visitors="$base/libstorage_visitors.rlib" \
        "${args[@]}" "$@" -Clinker="$packet/collect.sh" -Clink-arg=-Wl,--emit-relocs -o "$base/$role.pie"
}

for n in $(seq 64 127);do
    tag="legacy$n"
    if [[ ("$n" == 82 || "$n" == 110) && -d "$base/$tag" && -f "$base/$tag.pie" ]]; then
        python3 -B "$packet/sweep.py" "$base/$tag" "$base/$tag.pie" "$n"
        continue
    fi
    test ! -e "$base/$tag"
    test ! -e "$base/$tag.pie"
    trial "$tag" "-Cmetadata=sym41-$n" >&2
    python3 -B "$packet/sweep.py" "$base/$tag" "$base/$tag.pie" "$n"
    python3 -B - "$base/$tag" <<'PYTHON'
from pathlib import Path
import sys
path=Path(sys.argv[1])
for obj in path.glob("*.o"):
    obj.unlink()
path.rmdir()
path.with_suffix(".pie").unlink()
PYTHON
done
