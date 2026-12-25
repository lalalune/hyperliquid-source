#!/usr/bin/env bash
# Run from the repository root. All writes go to the caller's new scratch directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new scratch directory}"
out=$(cd "$1" && pwd)
(cd "$here" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$here/inputs.sha256"
sha256sum -c "$here/vendor.sha256"
for profile in four eight; do
  if test "$profile" = four; then
    python3 -B "$here/solve41.py" "$out/four" | cmp "$here/prediction.log" -
    cmp "$here/prediction.json" "$out/four/prediction.json"
  else
    python3 -B "$here/solve41.py" "$out/eight" --eight | cmp "$here/eight.log" -
    cmp "$here/eight.json" "$out/eight/prediction.json"
  fi
  cmp "$here/placed.bin" "$out/$profile/placed.bin"
done
python3 -B "$here/verify41.py"
python3 -B "$here/export41.py" "$out/export" | cmp "$here/export.log" -
echo "Verified detached evidence and proposal"
