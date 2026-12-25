#!/bin/bash
# Run at the repository root with NATIVE set to the directory of the two compiled archives.
set -euo pipefail
root=$PWD
packet=$(cd "$(dirname "$0")" && pwd)
export GIT_NO_LAZY_FETCH=1 NATIVE="$(realpath "${NATIVE:?}")"
commit=cdc638f715abe2378369fee274786954228f2b12
group=research/work-items/RE-009-i3910-storage-checkpoint-group
test "$(git rev-parse "$commit:$group/harness")" = 338b8d96c9ec57691601bcc12cd0fc53ba4fb492
mkdir "${1:?supply a new scratch path}"
scratch=$(realpath "$1")
git archive "$commit" "$group/harness" | tar -xf - -C "$scratch"
ln -s "$root/src" "$scratch/src"
cp "$packet"/{build.sh,link.py} "$scratch"
(cd "$scratch" && bash build.sh original) | tee "$scratch/compile.log"
python3 -B "$packet/capture.py" "$scratch/original"
python3 -B "$packet/replay.py" "$scratch/original/live.json.xz"
