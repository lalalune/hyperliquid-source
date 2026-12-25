#!/usr/bin/env bash
# Share chrono with the archived block's serializer by binding the same serde rlib.
set -euo pipefail
d=$(cd "$1" && pwd)
out=$2
units=$3
version=${4:-0.4.38}
mkdir "$out"
src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"chrono-$version"/src/lib.rs)
test "${#src[@]}" = 1
test -f "${src[0]}"
python3 -B - "${src[0]}" <<'PYTHON'
from hashlib import sha256
from pathlib import Path
import sys
import tarfile
p=Path(sys.argv[1]).resolve()
crate=p.parents[1]
registry=crate.parents[2]
archive=registry/'cache'/crate.parent.name/(crate.name+'.crate')
if sha256(archive.read_bytes()).hexdigest()!='a21f936df1771bf62b77f047b726c4625ff2e8aa607c01ec06e5a05bd8463401':
    raise ValueError('chrono registry checksum')
with tarfile.open(archive,'r:gz') as stream:
    for member in stream:
        if member.isfile() and member.name.startswith(crate.name+'/src/'):
            if stream.extractfile(member).read()!=(crate.parent/member.name).read_bytes():
                raise ValueError(member.name)
PYTHON
deps=$d/deps/release/deps
ser=$d/evm/release/deps
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units"
      -Clinker-plugin-lto -L "dependency=$deps" -L "dependency=$ser" -Awarnings)
for pkg in serde num_traits iana_time_zone;do
    case $pkg in serde) root=$ser;;*)root=$deps;;esac
    m=("$root"/lib$pkg-*.rlib)
    test "${#m[@]}" = 1
    args+=(--extern "$pkg=${m[0]}")
done
for feat in alloc clock iana-time-zone now std serde; do
    args+=(--cfg "feature=\"$feat\"")
done
rustc "${args[@]}" --crate-type=rlib --crate-name=chrono "${src[0]}" -o "$out/libchrono.rlib"
