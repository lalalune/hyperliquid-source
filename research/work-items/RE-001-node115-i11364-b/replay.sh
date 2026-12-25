#!/bin/bash
set -eu
d=research/work-items/RE-001-node115-i11364-b
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d work/i11364-b.XXXXXXXX)
bash "$d/build.sh" "$out"
python3 -B "$d/compare.py" "$out" > "$out/offline.log"
python3 - "$d/offline.log" "$out/offline.log" <<'REPLAY'
import re
import sys
from pathlib import Path


def report(path):
    for line in Path(path).read_text().splitlines(keepends=True):
        if line.startswith('CGU '):
            line = re.sub(r'Cs[0-9a-zA-Z]+_16alt_state_decode', 'Cs_16alt_state_decode', line)
        elif line.startswith('FDE '):
            # The object reader followed this CIE pointer. The output
            # compares its complete normalized CIE and the remaining FDE.
            raw, rest = line[4:].split(' ', 1)
            body = bytes.fromhex(raw)
            assert len(body) > 8 and int.from_bytes(body[4:8], 'little') != 0
            line = 'FDE ' + raw[:8] + '00000000' + raw[16:] + ' ' + rest
        yield line


assert list(report(sys.argv[1])) == list(report(sys.argv[2]))
REPLAY
cmp "$d/candidates.tsv" "$out/candidates.tsv"
tail -2 "$out/offline.log"
