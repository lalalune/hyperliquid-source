#!/usr/bin/env bash
set -euo pipefail
d=${1:?timestamp build}
[[ $d == work/* && -f "$d/normal/lib.rs" && ! -e "$d/amount" ]]
mkdir "$d/amount"
cp -R "$d/harness" "$d/amount/"
python3 - "$d" <<'PY'
from pathlib import Path
import sys
d = Path(sys.argv[1])
s = (d/"normal/lib.rs").read_text()
a = Path("research/work-items/RE-012-info-amount-chain-115/amount.rs").read_text()
a = a.replace("#[no_mangle]\n", "")
s = s.replace("&self.0.to_string()", "&format_amount(self.0)")
s = s.replace("pub struct Price(f64);", "pub struct Price(f64);\n"+a)
(d/"amount/harness/types/src/lib.rs").write_text(s)
PY
CARGO_TARGET_DIR="$PWD/$d/target" cargo +1.95.0 rustc --manifest-path "$d/amount/harness/Cargo.toml" \
    -p l4_app --release --offline --locked -j3 -- -C save-temps
for f in "$d"/normal/*.o;do cp "$d/target/release/deps/${f##*/}" "$d/amount/"; done
