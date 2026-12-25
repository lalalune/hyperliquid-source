#!/usr/bin/env bash
# Compile the base::fu probe with the ensure_dirs form of this packet; nothing is run. Usage: build.sh OUT_DIR.
# The workspace is RE-009-i3910-copy-file/build.sh (the RE-009-node115-file-utils base::fu probe, overlay
# fu_copy.rs and sleep_retry.rs) with one change applied before the build, written in ensure_dirs.patch.py:
# the parent lookup gets its own binding before dir. OUT/objects receives the base crate objects after
# ThinLTO, OUT/lib the other objects (used only to resolve relocations). MIT.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cf="$here/../RE-009-i3910-copy-file"
out=$(realpath -m "${1:?usage: build.sh OUT_DIR}")
rm -rf "$out"; mkdir -p "$out"
# build.sh of the copy-file packet assembles the workspace and builds it; build it, patch, build again.
bash "$cf/build.sh" "$out/b" > /dev/null 2>&1
python3 "$here/ensure_dirs.patch.py" "$out/b/ws/base/src/fu.rs"
find "$out/b/release/deps" -name "*.o" -delete
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/b" cargo +1.95.0 build --offline --release -q \
  --manifest-path "$out/b/ws/Cargo.toml" >&2
mkdir -p "$out/objects" "$out/lib"
for o in "$out"/b/release/deps/*.o; do
  case "$(basename "$o")" in
    *.base-*) cp "$o" "$out/objects/" ;;
    *) cp "$o" "$out/lib/" ;;
  esac
done
ls "$out/objects" | wc -l
