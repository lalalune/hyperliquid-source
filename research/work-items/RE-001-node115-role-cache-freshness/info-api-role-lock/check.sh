#!/bin/bash
set -eu
d=$(dirname "$0")
mkdir -p work/role-profile
p=work/role-profile
rustc +1.95.0 --edition=2021 -O -C panic=unwind "$d/lock.rs" -o "$p/release"
rustc +1.95.0 --edition=2021 -C panic=unwind "$d/lock.rs" -o "$p/debug"
sed 's/std::mem::ManuallyDrop::new((first, second))/(first, second)/' "$d/lock.rs" > "$p/retain.rs"
sed 's/if write {/if !write {/' "$d/lock.rs" > "$p/invert.rs"
for variant in retain invert; do
    rustc +1.95.0 --edition=2021 -O -C panic=unwind "$p/$variant.rs" -o "$p/$variant"
done
python3 "$d/replay.py" "$p/release" "$p/debug" "$p/retain" "$p/invert"
