#!/usr/bin/env bash
# Compile the base::fu probe with the zip_inner overlay of this packet; nothing is run. Usage: build.sh OUT_DIR.
# The workspace is the one of RE-001-node115-p06-ensure-dirs/build.sh (RE-009 base::fu probe, copy_file overlay,
# ensure_dirs binding the parent first); zip_inner.patch.py then reorders the Shell fields, appends fu_zip_inner.rs
# to base/src/fu.rs and adds two zip_inner callers to app/src/main.rs before the second build.
# OUT/objects receives the base crate objects after ThinLTO, OUT/lib the other objects (relocation targets only). MIT.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ed="$here/../RE-001-node115-p06-ensure-dirs"
out=$(realpath -m "${1:?usage: build.sh OUT_DIR}")
rm -rf "$out"; mkdir -p "$out"
bash "$ed/build.sh" "$out/e" > /dev/null 2>&1
mv "$out/e/b" "$out/b"; rm -rf "$out/e"
python3 "$here/zip_inner.patch.py" "$out/b/ws"
find "$out/b/release/deps" -name "*.o" -delete
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/b" cargo +1.95.0 build --offline --release -q \
  --manifest-path "$out/b/ws/Cargo.toml" >&2 2>/dev/null
mkdir -p "$out/objects" "$out/lib"
for o in "$out"/b/release/deps/*.o; do
  head -c4 "$o" | grep -q ELF || continue
  case "$(basename "$o")" in
    *.base-*) cp "$o" "$out/objects/" ;;
    *) cp "$o" "$out/lib/" ;;
  esac
done
ls "$out/objects" | wc -l
