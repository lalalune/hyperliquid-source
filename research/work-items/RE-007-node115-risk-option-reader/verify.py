#!/usr/bin/env python3
"""Static #115 closure and independently compiled hypothesis; no identity credit."""
import copy, hashlib, importlib.util, json, shutil, subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def module(name,path):
    s=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
C=module('closure',HERE.parent/'RE-007-node115-risk-upper-cleanup-closure/verify.py')
I=C.INV

def run(args):
    p=subprocess.run(args,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    print('$',' '.join(map(str,args)),flush=True);print(p.stdout,flush=True)
    if p.returncode: raise RuntimeError(p.returncode)
    return p.stdout

def main():
    t=I.Target(); rows=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204)['functions']
    C.verify(t,rows)
    r=next(r for r in I.load() if r['start_va']=='0x407a530')
    t.evidence(int(r['start_va'],16),r['status'],int(r['site'],16),int(r['ref'],16),int(r['text_va'],16),r['evidence'])
    I.check(I.reach(t,[0x3eed650])[0x3eed650]=={0x407a530},'callers')
    mutations=[('wrong FDE',lambda r:r[0].update(end='0x3eed6c5')),
      ('body',lambda r:r[0].update(sha256='0'*64)),
      ('interior helper',lambda r:r[0]['outgoing'][0].update(destination='0x3f4cb31')),
      ('different valid helper',lambda r:r[0]['outgoing'][0].update(destination='0x4125410')),
      ('missing edge',lambda r:r[0]['outgoing'].pop()),
      ('shifted caller',lambda r:r[0]['incoming'][0].update(site='0x407e402')),
      ('changed tag',lambda r:next(x for x in r[0]['instructions'] if x['site']=='0x3eed665').update(operands='byte ptr [rsp], 2'))]
    for name,change in mutations:
        bad=copy.deepcopy(rows);change(bad)
        try:C.verify(t,bad)
        except (ValueError,KeyError):print('negative rejected:',name)
        else:raise AssertionError(name)
    print('Target closure PASS: 116 bytes, one Clearinghouse caller, two exact FDE callees; all instructions pinned.')
    for stage in ['before','after']:
        if stage=='before':
            windows=I.registry()
            print('Overlaps before builds:',[w['id'] for w in windows.values() if w['start']<0x3eed6c4 and 0x3eed650<w['end']])
            bodies=[]
            run(['rustc','+1.95.0','--version'])
            for i in [1,2]:
                dest=ROOT/'work/risk-upper-option'/f'clean-{i}'
                if dest.exists():shutil.rmtree(dest)
                run(['cargo','+1.95.0','rustc','--offline','--locked','--release','--lib','--manifest-path',str(HERE/'rust/Cargo.toml'),'--target-dir',str(dest),'--','--emit=obj','-C','relocation-model=static'])
                obj=next((dest/'release/deps').glob('*.o'))
                data=obj.read_bytes();sec=next(s for s in I.sections(data) if s['name']=='.text.optional_float')
                body=data[sec['offset']:sec['offset']+sec['size']];bodies.append(body)
                print('Source body',len(body),hashlib.sha256(body).hexdigest())
                if i==1:
                    run(['objdump','-dr','-Mintel',str(obj)])
                    rel=run(['readelf','-rW',str(obj)])
                    I.check('next_present' in rel and 'read_float' in rel,'source helper symbols')
            I.check(bodies[0]==bodies[1],'two clean builds')
            I.check(len(bodies[0])==93 and len(bodies[0])!=116,'retain negative comparison')
            run(['cargo','+1.95.0','test','--offline','--locked','--manifest-path',str(HERE/'rust/Cargo.toml'),'--target-dir',str(ROOT/'work/risk-upper-option/tests')])
        else:
            print('Overlaps after builds:',[w['id'] for w in I.registry().values() if w['start']<0x3eed6c4 and 0x3eed650<w['end']])
    print('PASS static closure and model tests; MISMATCH source 93 B versus target 116 B. No registered window, masks, placed operands, dependency/first-party byte credit, or gate change.')
if __name__=='__main__':main()
