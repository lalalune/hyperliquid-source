#!/bin/bash
# last.sh decision|vsu|withdraw T: three builds that their packets make with a script, each with one more function at the end of the file (stage.py says why)
set -e; P=$(cd "$(dirname "$0")" && pwd); W=research/work-items; T=$2; D=$T/b/x; mkdir -p "$D"; R=$CROSS_TOOLCHAIN/rustc
tail() { python3 -B -c "import sys; sys.path.insert(0,'$P'); import stage; f=open(sys.argv[1],'a'); f.write(stage.TAIL)" "$1"; }
case $1 in
decision)   # the recipe of unwinding_callee.py, whose edit of the stand-in callee stays
  python3 -B - "$D" <<'Y'
import runpy, sys, shutil, subprocess
from pathlib import Path
text = Path('research/work-items/RE-011-i3917-bridge-unwind-objects/unwinding_callee.py').read_text()
cut = text.index('subprocess.run(')
sys.argv = ['x', sys.argv[1] + '/w', sys.argv[1] + '/o']
exec(compile(text[:cut], 'unwinding_callee.py', 'exec'), {'__file__': str(Path('research/work-items/RE-011-i3917-bridge-unwind-objects/unwinding_callee.py').resolve())})
Y
  tail "$D/w/deposit-decision/src/main.rs"
  ( cd "$D/w/deposit-decision"; cargo rustc --release --offline --locked --target-dir "$D/t" );;
vsu)
  cp $W/RE-011-node115-agy-bridge-batch1/vsu/*.rs "$D/"; tail "$D/vsu.rs"
  F="--target x86_64-unknown-linux-gnu --edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pic"
  $R $F --crate-name=dep "$D/dep.rs" -o "$D/libdep.rlib"
  $R $F --crate-name=vsu --cfg jemalloc_shim --extern dep="$D/libdep.rlib" --emit=obj "$D/vsu.rs" -o "$OBJOUT/vsu.o";;
withdraw)
  cp $W/RE-011-node115-bridge-identity-batch-1/probe.rs "$D/"; tail "$D/probe.rs"
  cargo build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path src/bridge/Cargo.toml --target-dir "$D/t"
  l=$D/t/x86_64-unknown-linux-gnu/release
  $R --target x86_64-unknown-linux-gnu --edition=2021 --crate-type=rlib -Crelocation-model=pie -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 --emit=obj --extern bridge="$l/libbridge.rlib" -L dependency="$l/deps" "$D/probe.rs" -o "$OBJOUT/probe.o";;
esac
