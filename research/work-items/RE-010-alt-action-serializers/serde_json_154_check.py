#!/usr/bin/env python3
"""Compare the stored record with a harness build that locks serde_json 1.0.154 instead of 1.0.140.

Copies rebuild.py and harness/ to work/re010-sj154/pkt (same depth below the repository root, so the
harness path dependency still resolves), sets serde_json =1.0.154, runs cargo update --precise (needs the
crates.io index or a filled Cargo cache), builds into a new directory and compares with comparison.json.
Read-only for the packet; the captured node is only read.
"""
import importlib.util, json, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/re010-sj154'
shutil.rmtree(WORK, ignore_errors=True)
PKT = WORK / 'pkt'
PKT.mkdir(parents=True)
shutil.copy(HERE / 'rebuild.py', PKT / 'rebuild.py')
shutil.copytree(HERE / 'harness', PKT / 'harness')
toml = PKT / 'harness/Cargo.toml'
toml.write_text(toml.read_text().replace('=1.0.140', '=1.0.154'))
subprocess.run(['cargo', '+1.95.0', 'update', '-p', 'serde_json', '--precise', '1.0.154'], cwd=PKT / 'harness', check=True)
spec = importlib.util.spec_from_file_location('sj154', PKT / 'rebuild.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
image = m.Image(m.NODE.read_bytes())
found, data = m.records(image, m.search(image, m.build(WORK / 'target')))
old = json.loads((HERE / 'comparison.json').read_text())['records']
o = {r['start']: r for r in old}
n = {r['start']: r for r in found}
common = set(o) & set(n)
print('stored records', len(old), 'serde_json 1.0.154 records', len(found))
print('only stored', len(set(o) - set(n)), 'only 1.0.154', len(set(n) - set(o)))
print('common records with another body', sum(o[s]['source_body_sha256'] != n[s]['source_body_sha256'] for s in common))
for s in sorted(set(o) - set(n)):
    r = o[s]
    print('only stored', hex(s), r['end'] - s, re.sub(r'^.*for\$u20\$', '', r['symbol']), 'basis caller' if isinstance(r['basis'], int) else r['basis'],
          hex(r['basis']) if isinstance(r['basis'], int) else '')
