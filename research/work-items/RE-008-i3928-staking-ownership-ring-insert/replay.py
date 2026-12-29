#!/usr/bin/env python3
"""Offline static checks and independently authored Rust models only."""
import hashlib,json,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
OUT=ROOT/'work/worker35/ring-insert-replay';OUT.mkdir(parents=True,exist_ok=True)
def run(args):
    p=subprocess.run(args,cwd=ROOT,text=True,capture_output=True)
    if p.returncode: raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout
static=run([sys.executable,'-B',str(HERE/'check.py')])
version=run(['rustc','--version']);assert version.startswith('rustc 1.95.0 '),version
builds=[]
for name in ['probe-a','probe-b']:
    binary=OUT/name
    run(['rustc','--edition=2021','-C','opt-level=2',str(HERE/'probe.rs'),'-o',str(binary)])
    builds.append(hashlib.sha256(binary.read_bytes()).hexdigest())
assert builds[0]==builds[1]
positive=json.loads(run([str(OUT/'probe-a')]))
negatives={}
for mutation in ['reverse_moves','stride40','strict_wrap','tie_back','stale_head','row40']:
    p=subprocess.run([str(OUT/'probe-a'),mutation],cwd=ROOT,text=True,capture_output=True)
    (OUT/(mutation+'.stderr')).write_text(p.stderr, encoding="utf-8")
    assert p.returncode!=0 and ('assertion' in p.stderr or 'range end index' in p.stderr),mutation
    lines=p.stderr.splitlines()
    negatives[mutation]={'exit':p.returncode,'diagnostic':lines[2] if len(lines)>2 else p.stderr,
                         'stderr_sha256':hashlib.sha256(p.stderr.encode()).hexdigest()}
result={'rustc':version.strip(),'static':json.loads(static),'positive':positive,
        'model_build_sha256':builds,'negative_controls':negatives}
(OUT/'validation.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
print(json.dumps(result,indent=2))
