#!/usr/bin/env bash
set -euo pipefail
d=${1:?existing timestamp build}
[[ $d == work/* && -f "$d/normal/lib.rs" && ! -e "$d/flags" ]]
mkdir "$d/flags"
cp -R "$d/harness" "$d/flags/"
cp "$d/normal/lib.rs" "$d/flags/harness/types/src/lib.rs"
CARGO_TARGET_DIR="$PWD/$d/target" cargo +1.95.0 rustc --manifest-path "$d/flags/harness/Cargo.toml" \
    -p l4_app --release --offline --locked -j3 --config 'profile.release.package.l4_rmp_user.codegen-units=3' \
    --message-format=json -- -C save-temps > "$d/flags/artifacts.jsonl"
python3 - "$d" <<'PY'
from pathlib import Path
import shutil, sys
d = Path(sys.argv[1])
for f in (d/"target/release/deps").glob("l4_app-*.l4_rmp_user-*.rcgu.o.rcgu.o"):
    if not (d/"normal"/f.name).exists():
        shutil.copyfile(f, d/"flags"/f.name)
PY
