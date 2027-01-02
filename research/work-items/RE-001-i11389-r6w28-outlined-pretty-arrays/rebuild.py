#!/usr/bin/env python3
# MIT. Rebuild authored candidates offline; do not run any built executable.
import os,subprocess,importlib.util,json
from pathlib import Path
P=Path(__file__).resolve().parent;R=P.parents[2]
env=dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(P/'build-replay'),RUSTFLAGS='-C save-temps')
subprocess.run(['cargo','build','--locked','--offline','--release','--manifest-path',str(P/'harness/Cargo.toml'),'-j2'],cwd=R,env=env,check=True)
s=importlib.util.spec_from_file_location('census',R/'research/work-items/RE-002-i3929-harness-same-extent-census/census.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
actual=[]
for f in sorted((P/'build-replay/release/deps').glob('w28*.o')):
 for names,b,rels in m.object_functions_xindex(f.read_bytes()):
  if '7element' in names[0]:actual.append((names[0],b.hex(),[list(x) for x in rels]))
expected=[(r['symbol'],r['hex'],r['relocations']) for r in json.loads((P/'candidates.json').read_text())]
if not (sorted(actual)==sorted(expected)):
    raise AssertionError()
print('PASS: nine independently rebuilt candidate bodies and relocation records unchanged')
