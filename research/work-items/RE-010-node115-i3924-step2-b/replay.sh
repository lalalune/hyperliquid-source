#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-010-node115-i3924-step2-b
w=work/i3924-step2-b
mkdir -p "$w"
python3 -B "$p/verify.py" | tee "$w/replay.log"
python3 -B - "$p" "$w" <<'CHECK'
from hashlib import sha256
import json
from pathlib import Path
import sys

def checked_log(folder, log):
    data = (folder / 'records.json').read_bytes()
    text = (folder / log).read_text()
    for prefix, digest in [
        ('records.json ', sha256(data).hexdigest()),
        ('Two identical pending objects ', json.loads(data)['deferred']['object_sha256']),
    ]:
        line = prefix + digest + '\n'
        if text.count(line) != 1:
            raise SystemExit(f'{log} does not agree with {prefix.strip()}')
        text = text.replace(line, prefix + '<verified>\n')
    return text

if checked_log(Path(sys.argv[1]), 'offline.log') != checked_log(Path(sys.argv[2]), 'replay.log'):
    raise SystemExit('Replay log differs')
CHECK
(cd "$p" && sha256sum -c MANIFEST.sha256)
