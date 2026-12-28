#!/usr/bin/env python3
"""Make every table again, check them, and write offline.log and MANIFEST.sha256. Run it after an owner change or a new window; it needs about 700 MB."""
import hashlib, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
log = ''
for script, mode in (('inventory.py', '--write'), ('measure.py', '--write'), ('inventory.py', '--check'), ('measure.py', '--check')):
    r = subprocess.run([sys.executable, '-B', str(HERE / script), mode], capture_output=True, text=True)
    print(script, mode, 'exit', r.returncode)
    if r.returncode:
        raise SystemExit(r.stdout[-2000:] + r.stderr[-2000:])
    if mode == '--check':
        log += '$ %s %s\n' % (script, mode) + r.stdout
(HERE / 'offline.log').write_text(log, encoding="utf-8")
names = sorted(p.name for p in HERE.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256')
(HERE / 'MANIFEST.sha256').write_text(''.join('%s  %s\n' % (hashlib.sha256((HERE / n).read_bytes()).hexdigest(), n) for n in names), encoding="utf-8")
