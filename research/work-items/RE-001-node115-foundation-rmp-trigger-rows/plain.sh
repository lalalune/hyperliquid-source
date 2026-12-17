#!/usr/bin/env bash
# Negative control. Keep the two market markers and change only the size type.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p work
probe=$(mktemp -d work/plain-size.XXXXXX)
mkdir "$probe/src"
cp "$here"/{build.sh,Cargo.lock} "$probe/"
sed -e 's|../../../src/|../../src/|g' -e 's|"../RE-008-|"../../research/work-items/RE-008-|' "$here/Cargo.toml" >"$probe/Cargo.toml"
cp "$here/src/main.rs" "$probe/src/"
sed 's/type Sz = Option<M::Sz>;/type Sz = M::Sz;/' "$here/src/lib.rs" >"$probe/src/lib.rs"
bash "$probe/build.sh" "$probe/target" >&2
python3 -B "$here/replay.py" --plain "$probe/target"
