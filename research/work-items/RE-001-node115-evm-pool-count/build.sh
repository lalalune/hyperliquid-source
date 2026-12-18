set -eu
p=research/work-items/RE-001-node115-evm-pool-count
d=work/pool13
mkdir -p "$d/$1"
# Keep the existing control's map and entry instantiations. Substitute
# the other insertion packet's destructor witness for its Vec<String>.
python3 - "$d/$1.rs" "$p" <<'PY'
from pathlib import Path
import sys
out,p=map(Path,sys.argv[1:])
control=(p.parent/'RE-001-node115-l1map-insert-cleanup/insert.rs').read_text().split('#[cfg(test)]')[0]
item=(p.parent/'RE-001-i3906-a-vector-insert/lib.rs').read_text()
types=item[item.index('#[repr(C)]'):item.index('pub fn append')]
probe=control[:control.index('#[repr(C)]')]+types+control[control.index('#[repr(C)]\npub struct Row'):]
out.write_text(probe.replace('"../RE-', '"../../research/work-items/RE-')+(p/'probe.rs').read_text())
PY
label=$1
shift
rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=on --crate-name upd "$d/$label.rs" -Clto=thin -Ccodegen-units=256 --crate-type=cdylib -Csave-temps --out-dir "$d/$label" -Cllvm-args=-threads=3 "$@"
