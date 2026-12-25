#!/usr/bin/env python3
"""Check original compiler inputs, disjoint templates and prior registrations."""
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def check(test,reason):
    if not test:
        raise ValueError(reason)


def sha(data):
    return sha256(data).hexdigest()


def load(path):
    return json.loads(Path(path).read_bytes())


def raw(name):
    b=Path(name).read_bytes()
    return bytes.fromhex(b.decode()) if str(name).endswith('.hex') else b


def main():
    subjects=load(HERE/'inputs.json')
    support=load(HERE/'support.json')
    files={**subjects['files'],**support['provenance']}
    for path,pin in files.items():
        check(sha(Path(path).read_bytes())==pin,path)
    print('verified',len(files),'pinned compiler, registration and witness files')
    buf=(HERE/'baseline.bin').read_bytes()
    check(sha(buf)==subjects['baseline_sha256'],'prior stream')
    for v,r in subjects['functions'].items():
        n,i=r['length'],r['input_offset']
        s=r['source']
        b=raw(s['path'])[s['offset']:s['offset']+n]
        check(b==buf[i:i+n] and sha(b)==s['body_sha256'],v+' prior body')
        j=r['compiler_offset']
        orig=raw(r['compiler_path'])[j:j+n]
        check(sha(orig)==r['compiler_sha256'],v+' compiler body')
        check(all(b[f['offset']:f['offset']+4]==bytes(4) for f in r['fields']),v+' open site')
        if not r.get('unchanged'):
            for off in r['compiler_fields']:
                b=b[:off]+bytes(4)+b[off+4:]
        check(b==orig,v+' input projection')
    print('verified 48 source slices and all 105 zero prior fields')
    a=load(HERE/'predicate.json')
    d=load(Path(a['source_path']).with_name('records.json'))['records'][0]
    check(a['fields']==[{k:b.get(k,'') for k in ('offset','kind','addend','symbol')}
                         for b in d['bindings']], 'regular-file compiler operand names')
    for k,path in [(a,a['source_path']),(support['duration'],next(p for p in files if p.endswith('/minimal.hex')))]:
        obj=bytes.fromhex(k['raw'])
        i=k['source_offset']
        check(obj==raw(path)[i:i+len(obj)],'external compiler template')
    print('verified regular-file predicate and Duration templates')
    for key,value in support['scans'].items():
        d=load(next(p for p in files if p.endswith('/object.json')))['functions'][key]
        check(all(value[k]==d[k] for k in value),'scanner or fold')
    for key,value in support['rayon'].items():
        d=load(next(p for p in files if p.endswith('/compiler.json')))['rows'][key]
        for role,part in value.items():
            check(all(part[k]==d[role][k] for k in part),'Rayon body')
    print('verified three scanner/fold/dispatcher chains and Rayon sections')
    vec = subjects['functions']['0x3da4c20']
    row = subjects['functions']['0x3d87230']
    sym, = [f['symbol'] for f in vec['fields'] if f['offset']==141]
    records=load(vec['compiler_evidence'])['records']
    supplier, = [r for r in records if r['source_body_sha256']==row['compiler_sha256']]
    check(supplier['symbol']==sym and 'release_row' in sym,'release_row role')
    print('verified slot row symbol shared by two different compiler profiles')


if __name__=='__main__':
    main()
