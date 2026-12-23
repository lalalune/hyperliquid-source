#!/usr/bin/env bash
# RE-004 #3908: rebuild the spot user-order check twice, build a changed control, run the census.
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/spot-user-check.XXXXXXXX)
unset RUSTFLAGS
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print(platform.python_version(),capstone.__version__,elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$p/probe.rs" "$p/verify.py"
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs"
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -Vv | sed -n "s/^commit-hash: //p")
flags=(--remap-path-prefix "$p/=" --remap-path-prefix "$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 --crate-type cdylib
       -Clto=thin -Csave-temps -Cllvm-args=-threads=2)
for pass in a b changed; do
    mkdir "$out/$pass"
    src="$p/probe.rs"
    if [[ $pass == changed ]]; then
        python3 - "$src" "$out/probe.rs" <<'PY'
import sys
s = open(sys.argv[1]).read()
old = "    let token: usize;\n    if user_check::blocked"
assert s.count(old) == 1
s = s.replace(old, "    if user_check::blocked").replace("    token = ctx.meta", "    let token: usize;\n    token = ctx.meta")
open(sys.argv[2], "w").write(s)
PY
        src="$out/probe.rs"
        cp -r "$p/l1" "$out/l1"
    fi
    rustc +1.95.0 "${flags[@]}" --out-dir "$out/$pass" "$src"
done
python3 -B "$p/verify.py" --build "$out" "$@"
python3 -B "$p/verify.py"
