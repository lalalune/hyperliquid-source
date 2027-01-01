#!/usr/bin/env bash
# Use the same dependencies and compiler options as the successful probe.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
root=$1
p=$(dirname "$0")
for variant in repeat swapped; do
    dir=$root/$variant
    mkdir -p "$dir"
    sed "s|out=\$root/ticker|out=\$root/$variant|" "$p/build.sh" > "$dir/build.sh"
    if [[ "$variant" == repeat ]]; then
        sed 's/Some(((), None))/Some(((), delay))/' "$p/driver.rs" > "$dir/input.rs"
    else
        sed 's/if force {/if !force {/' "$p/driver.rs" > "$dir/input.rs"
    fi
    sed -i 's|cp "$p/driver.rs"|cp "$p/input.rs"|' "$dir/build.sh"
    bash "$dir/build.sh" "$root" --cached
done
python3 - "$root" <<'PY'
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-001-foundation-shell-spawn-2b3c9d0')
from check import c, digest

t = c.Target()
assert t.fde[0x2cf08b0] - 0x2cf08b0 == 650
print(c.SHA, hex(0x2cf08b0), 650)
for variant, expected in [('repeat', 794), ('swapped', 654)]:
    directory = Path(sys.argv[1])/variant
    body, = [fn[1] for path in directory.glob('sched.sched.*.rcgu.o')
             for fn in c.Obj(path).funcs if '9poll_next' in fn[0] and 'Unfold' in fn[0]]
    print(variant, len(body), digest(body))
    assert len(body) == expected != 650
PY
