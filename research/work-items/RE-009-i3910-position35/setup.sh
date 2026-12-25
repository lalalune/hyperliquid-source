#!/bin/bash
# Build the natural profile in private scratch. No invocation of either ELF.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
out=${1:?new private directory}
mkdir "$out"
out=$(cd "$out" && pwd)
p=research/work-items/RE-009-i3910-marker-reference
b=research/work-items/RE-009-i3910-marker-followup
historical=f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21
rev=${MARKER_REV:-$(git rev-parse HEAD)}
mapfile -t roots < "$b/roots.txt"
mkdir "$out/graph"
extra=(src/node115-base/src/{limited_display,build_mode,metadata_probe}.rs)
git archive "$rev" -- "${extra[@]}" "${roots[@]}" "$p" \
    research/work-items/RE-009-i3910-storage-dec24-shell-files \
    research/work-items/RE-009-node115-checkpoint-home-selection \
    research/work-items/RE-009-i3910-copy-file | tar -xf - -C "$out/graph"
if [[ "$rev" != "$historical" ]]; then
    # Reconstruct the pre-layout argument owner only for known postimages.
    PYTHONPATH=research/work-items/RE-009-i3910-arguments-link python3 -B - "$out/graph" <<'PY'
from pathlib import Path
import sys
from stage import restore_arguments
restore_arguments(Path(sys.argv[1]))
PY
    patch -E -d "$out/graph" --batch --fuzz=0 -p1 < "$(dirname "$0")"/historical.patch
fi
python3 -B "$(dirname "$0")"/inputs.py "$out/graph" | cmp - "$(dirname "$0")"/logs/graph.log
python3 -B - "$out" "$rev" "$b" <<'PY'
from pathlib import Path
import subprocess, sys
sys.path.insert(0, sys.argv[3])
import prepare as q

w = Path(sys.argv[1])
cmd = ["git", "ls-tree", "-r", "--name-only", sys.argv[2], "--", *q.HERE.joinpath("roots.txt").read_text().splitlines()]
skip = ("/tests/", "/benches/", "/examples/", "node115-db/archive-block/", "node115-db/checkpoint-hash/")
names = sorted(p for p in subprocess.check_output(cmd, text=True).splitlines()
               if p.endswith((".rs", ".toml")) and not any(s in p for s in skip))
q.check_graph(w / "graph", names, q.NOW)
PY
printf '%s\n' "$out"
(cd "$out/graph" && sha256sum "${extra[@]}")
if [[ -n "${NATIVE_LIB_DIR:-}" ]]; then
    (cd "$NATIVE_LIB_DIR" && pwd) > "$out/native-dir"
else
    (
        cd "$out/graph"
        CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/native" CARGO_PROFILE_DEV_DEBUG=0 \
            cargo +1.95.0 build --locked --offline -j1 --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml
    )
    libs=("$out"/native/debug/build/librocksdb-sys-*/out/librocksdb.a)
    test "${#libs[@]}" -eq 1
    dirname "${libs[0]}" > "$out/native-dir"
fi
(cd "$(cat "$out/native-dir")" && sha256sum librocksdb.a libsnappy.a)
rustc +1.95.0 -vV
cargo +1.95.0 -V
c++ --version | head -1
python3 -B -c 'import sys,numpy,capstone; print("Python",sys.version.split()[0],"NumPy",numpy.__version__,"Capstone",capstone.__version__)'
(cd "$out/graph/$p" && sha256sum Cargo.toml Cargo.lock *.rs base/Cargo.toml predicates/Cargo.toml */src/*.rs)
bash "$(dirname "$0")"/compile.sh "$out" natural
