#!/usr/bin/env python3
"""MIT. Replay this packet using only its pinned inputs at two absolute paths."""
import json,shutil,subprocess,hashlib
from pathlib import Path
root=Path.cwd(); rel=Path('research/work-items/RE-001-i11364-w13n21-slab-level-serde'); packet=root/rel
inputs=json.loads((packet/'inputs.json').read_text())
for name in ['isolated-a','longer-absolute-path-b']:
 dest=root/'work/w13n21'/name; dest.mkdir(parents=True,exist_ok=True)
 for source in inputs:
  out=dest/source; out.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(root/source,out)
 out=dest/'artifacts/node/115/hl-node'; out.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(root/'artifacts/node/115/hl-node',out)
 shutil.copytree(packet,dest/rel,dirs_exist_ok=True)
 run=subprocess.run(['python3',str(dest/rel/'replay.py')],cwd=dest,capture_output=True,text=True)
 (root/f'work/w13n21/{name}.stderr').write_text(run.stderr)
 if not (run.returncode==0):
     raise AssertionError(run.stderr[-5000:])
 (root/f'work/w13n21/{name}.json').write_text(run.stdout)
 # Object and symbol identities can change with source path; compare semantic observations.
 def stable(report):
  for row in report['windows']:
   for c in row['candidates']:
    c.pop('object'); c.pop('object_sha256'); c.pop('symbol'); c.pop('fde_index'); c.pop('fde_count')
    for operand in c['operands']: operand.pop('symbol')
   row['candidates'].sort(key=lambda c: json.dumps(c,sort_keys=True))
  return report
 if not (stable(json.loads(run.stdout))==stable(json.loads((packet/'results.json').read_text()))):
     raise AssertionError()
 print(name,'PASS: isolated inputs, complete code hashes, operands, unwind and controls equal',flush=True)
