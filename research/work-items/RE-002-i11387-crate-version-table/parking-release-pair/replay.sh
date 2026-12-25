#!/bin/bash
set -eu
p=$(dirname "$0")/..
for n in 2 3; do
  echo "parking_lot 0.12.$n"
  sha256sum <"work/pl$n.crate"
  cat "$1/$n/workspace/Cargo.lock"
  python3 -B "$p/parking-mutex-tls/replay.py" "$1/c$n"
  python3 -B "$p/parking-condvar-tls/compare.py" "$1/c$n"
done
python3 - "$1" <<'PY'
from pathlib import Path
from difflib import unified_diff
import sys
roots = [Path(sys.argv[1])/n/'workspace/src' for n in ('2','3')]
a,b = [{p.relative_to(root):p.read_bytes() for p in root.rglob('*') if p.is_file()} for root in roots]
assert a.keys() == b.keys()
key, = [k for k in a if a[k] != b[k]]
assert str(key) == 'lib.rs' and b[key].startswith(a[key])
print('Source delta',len(a),'files',key)
print('\n'.join(unified_diff(a[key].decode().splitlines(), b[key].decode().splitlines(),
                            fromfile='0.12.2',tofile='0.12.3',lineterm='',n=0)))
PY
