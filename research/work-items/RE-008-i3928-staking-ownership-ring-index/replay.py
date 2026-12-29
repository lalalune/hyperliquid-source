#!/usr/bin/env python3
"""Run static checks and only independently authored Rust; never run the target."""
import hashlib, pathlib, subprocess, sys
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
OUT=ROOT/'work/worker35/ring-index-replay'
OUT.mkdir(parents=True,exist_ok=True)
def run(args, **kwargs):
    print('+',' '.join(map(str,args)),flush=True)
    return subprocess.run(list(map(str,args)),check=True,**kwargs)
run([sys.executable,'-B',P/'check.py'])
run(['rustc','--version'])
run(['objdump','--version'],stdout=(OUT/'objdump-version.txt').open('w'))
source=P/'probe.rs'
for name in ['first','repeat']:
    run(['rustc','--edition=2021','-O',source,'-o',OUT/name])
a=(OUT/'first').read_bytes(); b=(OUT/'repeat').read_bytes()
assert a==b
print('Two optimized builds identical:',hashlib.sha256(a).hexdigest(),flush=True)
run([OUT/'first'])
mutants={
 'seam-physical-index':('return Ok(first)','return Ok(0)'),
 'second-slice-offset':('map(|i| first+i).map_err(|i| first+i)','map(|i| i).map_err(|i| i)'),
 'wrong-seam-direction':('rows[0].key.cmp(key)','key.cmp(&rows[0].key)'),
 'miss-after-element':('std::cmp::Ordering::Less => Err(base + 1)','std::cmp::Ordering::Less => Err(base)'),
 'wrap-boundary':('head+i >= cap','head+i > cap'),
 'last-key-byte-ignored':('rows[base].key.cmp(key)','rows[base].key[..19].cmp(&key[..19])'),
}
s=source.read_text(encoding="utf-8")
for name,(old,new) in mutants.items():
    assert s.count(old)==1,(name,s.count(old))
    path=OUT/(name+'.rs'); path.write_text(s.replace(old,new), encoding="utf-8")
    run(['rustc','--edition=2021','-O',path,'-o',OUT/name])
    r=subprocess.run([str(OUT/name)],capture_output=True,text=True)
    (OUT/(name+'.log')).write_text(r.stdout+r.stderr, encoding="utf-8")
    assert r.returncode==101,(name,r.returncode)
    assert 'panicked' in r.stderr,name
    print('REJECTED compiled model control:',name,'exit',r.returncode,flush=True)
print('PASS: six independently compiled incorrect models rejected; no target execution or emulation',flush=True)
