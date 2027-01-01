#!/usr/bin/env python3
"""MIT; independent GNU binutils checks and target corruption control."""
import gzip, hashlib, importlib.util, json, re, subprocess
from pathlib import Path
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
B=ROOT/'artifacts/node/115/hl-node'
rows=[json.loads(s) for s in gzip.decompress((P/'unclaimed.jsonl.gz').read_bytes()).splitlines()]
m=json.loads((P/'measurements.json').read_text())
assert len(rows)==m['unclaimed_count']
assert sum(r['size'] for r in rows)==m['unclaimed_bytes']
assert len({r['start'] for r in rows})==len(rows)
assert rows==sorted(rows,key=lambda r:(-r['size'],int(r['start'],16)))
selected={int(r['start'],16):r for r in rows[:12]}
frames=[]
p=subprocess.Popen(['readelf','--debug-dump=frames',str(B)],stdout=subprocess.PIPE,text=True)
for line in p.stdout:
 match=re.search(r' FDE .* pc=([0-9a-f]+)\.\.([0-9a-f]+)',line)
 if match and int(match[1],16) in selected:
  row=selected[int(match[1],16)]
  assert int(match[2],16)==int(row['end'],16)
  frames.append(line.strip())
assert p.wait()==0 and len(frames)==12
sample=[]
for row in rows[:12]:
 for call in row['calls'][:1]:
  a=int(call['site'],16)
  s=subprocess.check_output(['objdump','-d','-Mintel',f'--start-address={a}',f'--stop-address={a+6}',str(B)],text=True)
  lines=[l.strip() for l in s.splitlines() if re.match(r'\s*[0-9a-f]+:',l)]
  assert lines and 'call' in lines[0]
  if call['kind']=='direct': assert re.search(r'call\s+'+call['target'][2:]+r'\b',lines[0])
  sample.append(lines[0])
# The target gate rejects a byte mutation, not merely a supplied release label.
spec=importlib.util.spec_from_file_location('replay',P/'replay.py')
rp=importlib.util.module_from_spec(spec);spec.loader.exec_module(rp)
b=bytearray(B.read_bytes()); b[-1]^=1
try: rp.ow.Image(bytes(b))
except ValueError as e: assert 'SHA-256 mismatch' in str(e)
else: raise AssertionError('corruption accepted')
out={'readelf':subprocess.check_output(['readelf','--version'],text=True).splitlines()[0],
     'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],
     'top12_fde_headers':frames,'top12_first_call_disassembly':sample,
     'controls':['row count, total bytes, uniqueness and ordering passed','top12 FDE ends independently agree with readelf',
                 'top12 first resolved call sites independently decoded by objdump','one-byte target mutation rejected']}
print(json.dumps(out,indent=2, sort_keys=True))
