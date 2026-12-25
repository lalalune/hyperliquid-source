#!/bin/bash
# From a private historical source tree, with a read-only directory
# containing the three changed production files passed as argument.
set -euo pipefail
q=$(cd "$(dirname "$0")" && pwd)
overlay=$(cd "$1" && pwd)
db=src/node115-db
pub=$db/src/db_home/publish.rs
kv=$db/rocksdb-checkpoint/kv.rs
restore=$db/src/db_home/restore.rs
p=research/work-items/RE-009-i3910-marker-reference
test -f work/old/results/calibrated.json
test ! -e .git
for f in "$pub" "$kv" "$restore"; do
    test -f "$overlay/$f"
    test "$(readlink -f "$f")" = "$(pwd -P)/$f"
    test "$(stat -c %h "$f")" = 1
done
sha256sum -c --quiet "$p/PINNED.sha256"
printf '%s  %s\n' e8cc2f18dd93493fa517cb824873c1a5a72169ee24093da24d445546e219649b "$kv" 1e0dcd70906b6ecfcf2d8b28d5a875f33edb76545d8c0ac083698f6caf4203ba "$restore" | sha256sum -c -
(cd "$overlay"; printf '%s  %s\n' bdfa1fb971697171a18a6b4b64fe94cde9e91918ac155fb4499ec6d6886f5e4d "$pub" 208ff9ec83c1ddf0f560d901620c2d7d9b98d8bad2826fd5f093876379fc2c95 "$kv" bb5604f7b3d710a9fe7979623ce3901dc46a7114fb7000db121aaf96c0e4f523 "$restore" | sha256sum -c -)
bash "$q/rebuild.sh" old diagnostic
cp "$overlay/$pub" "$pub"
bash "$q/rebuild.sh" publish natural
cp "$overlay/$kv" "$kv"
cp "$overlay/$restore" "$restore"
for mode in natural untracked calibrated diagnostic shift; do
    bash "$q/rebuild.sh" current "$mode"
done
python3 -B "$p/check.py" --folder work/current/results --self-test
