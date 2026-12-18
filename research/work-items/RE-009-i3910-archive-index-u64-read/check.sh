#!/usr/bin/env bash
# Offline reproduction for RE-009-i3910-archive-index-u64-read.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:-"$root/work/i3910-u64-read-check"}
deps=$(bash "$here/build.sh" "$out/probe")
object=$(python3 - "$deps" <<'PY'
import glob, os, sys
from elftools.elf.elffile import ELFFile
hits = []
for path in glob.glob(os.path.join(sys.argv[1], "*.rcgu.o*")):
    with open(path, "rb") as stream:
        if stream.read(4) != b"\x7fELF":
            continue
        stream.seek(0)
        elf = ELFFile(stream)
        for section in elf.iter_sections():
            if section.name.startswith(".text.") and "5Table8read_u6417h" in section.name:
                hits.append(path)
if len(hits) != 1:
    raise SystemExit(f"read_u64 objects found: {len(hits)}")
print(hits[0])
PY
)
python3 "$here/compare.py" "$deps" "$object"
python3 "$here/check_relocation_mutation.py" "$deps" "$object"
python3 "$here/compare.py" --static
(cd "$root" && python3 -m unittest tests/test_archive_index_u64_read_115.py)
CARGO_TARGET_DIR="$out/archive-tests" cargo +1.95.0 test --offline --locked \
    --manifest-path "$root/src/node115-db/archive-block/Cargo.toml" --features archive-index
