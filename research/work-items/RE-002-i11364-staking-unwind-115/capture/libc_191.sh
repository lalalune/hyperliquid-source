#!/bin/bash
# Build variant for the two RE-008-node115-cstaking-map-readers packets, applied only inside the scratch worktree.
# Their lock files name libc 0.2.192 (dependency of the allocator crate); the build host has 0.2.191 cached and this
# pass downloads nothing. The ledger still binds a function only when its code equals the node outside relocations.
#   libc_191.sh PACKET     (run at the worktree root)
set -uo pipefail
lock=research/work-items/$1/harness/Cargo.lock
python3 - "$lock" <<"PY"
import sys
p = sys.argv[1]
s = open(p).read()
for old, new in (("0.2.192", "0.2.191"), ("8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308", "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a")):
    if s.count(old) != 1:
        raise SystemExit("lock file changed: " + old)
    s = s.replace(old, new)
open(p, "w").write(s)
PY
[ $? = 0 ] || exit 1
python3 -B "research/work-items/$1/verify.py" --rebuild
code=$?
git checkout -q -- "$lock"
exit $code
