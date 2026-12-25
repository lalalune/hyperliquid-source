#!/usr/bin/env bash
# Rediscover the generated-name function under its original split link.
set -euo pipefail
d=$1
d=$(cd "$d" && pwd)
w=research/work-items/RE-001-node115-foundation-registration-retry
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="$d/target" TMPDIR="$d"
mkdir -p "$d/name/$w"
cp "$w"/{Cargo.lock,Cargo.toml,*.rs,build.sh} "$d/name/$w"
[ -L "$d/name/src" ] || ln -s "$PWD/src" "$d/name/src"
cd "$d/name"
# The offline registry cache lacks rand 0.8.5. Substitute the repository's
# vendored copy of the same crate in the isolated scratch manifest.
python3 -B - "$w" <<'PY'
import sys,tomllib
from pathlib import Path
w=Path(sys.argv[1])
manifest=w/"Cargo.toml"
s=manifest.read_text()
assert s.count('rand = "=0.8.5"') == 1
old=tomllib.loads((w/"Cargo.lock").read_text())
manifest.write_text(s.replace('rand = "=0.8.5"', 'rand = { version = "=0.8.5", path = "../../../src/net-utils/vendor/rand-0.8.5" }'))
(w/"prior.lock").write_text((w/"Cargo.lock").read_text())
PY
cargo +1.95.0 build --release --offline -j1 --manifest-path "$w/Cargo.toml" --message-format=json > "$d/name.jsonl"
python3 -B - "$d" <<'PYTHON'
from pathlib import Path
import json,sys
base=Path(sys.argv[1]); deps=base/"name-libs"; deps.mkdir()
for line in (base/"name.jsonl").read_text().splitlines():
    record=json.loads(line)
    if record["reason"]=="compiler-artifact":
        for f in record["filenames"]:
            path=Path(f)
            if path.suffix==".rlib":
                (deps/path.name).symlink_to(path)
    if record["reason"]=="compiler-message" and record["message"]["level"]=="error":
        raise ValueError(record["message"]["rendered"])
PYTHON
python3 -B - "$w" <<'PY'
import sys,tomllib
from pathlib import Path
w=Path(sys.argv[1])
a,b=(tomllib.loads((w/file).read_text()) for file in ("prior.lock","Cargo.lock"))
row,=[r for r in a["package"] if r["name"]=="rand"]
assert row["version"]=="0.8.5"
del row["source"],row["checksum"]
assert a==b
print("PASS exact locked versions, local rand 0.8.5")
PY
bash "$w/build.sh" "$d/name-out" "$d/name-libs"
nm -SC "$d/name-out/park" |grep 'generator::fresh_name'
du -sh "$d"
