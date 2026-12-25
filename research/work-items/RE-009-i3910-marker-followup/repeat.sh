#!/bin/bash
# Replay the historical natural link at exactly the publish/current path.
set -euo pipefail
q=$(cd "$(dirname "$0")" && pwd)
overlay=$(cd "$1" && pwd)
db=src/node115-db
p=research/work-items/RE-009-i3910-marker-reference
test -f work/current/results/shift.json
test ! -e .git
for f in "$db"/{rocksdb-checkpoint/kv.rs,src/db_home/{publish,restore}.rs}; do
    test -f "$overlay/$f"
    test "$(readlink -f "$f")" = "$(pwd -P)/$f"
    test "$(stat -c %h "$f")" = 1
    cp "$overlay/$f" "$f"
done
sha256sum -c --quiet "$p/PINNED.sha256"
printf '%s  %s\n' e8cc2f18dd93493fa517cb824873c1a5a72169ee24093da24d445546e219649b "$db/rocksdb-checkpoint/kv.rs" 1e0dcd70906b6ecfcf2d8b28d5a875f33edb76545d8c0ac083698f6caf4203ba "$db/src/db_home/restore.rs" | sha256sum -c -
bash "$q/rebuild.sh" repeat natural
