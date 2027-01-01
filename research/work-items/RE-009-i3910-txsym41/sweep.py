#!/usr/bin/env python3
"""Change only the consumer crate disambiguator. No target image or prior record is read."""
from argparse import ArgumentParser
from collections import defaultdict
from hashlib import sha256
from itertools import combinations
from pathlib import Path
import shutil
import subprocess
import sys

import unwind_compare_115 as u
from unwind_compare_115 import require

HERE = Path(__file__).resolve().parent
TYPES = ('TxLegacy', 'TxEip2930', 'TxEip1559', 'TxEip4844', 'TxEip7702')
COUNT = 1024


def digest(b):
    return sha256(b).hexdigest()


def rank(values):
    require(len(set(values)) == len(values) == 5, 'five disjoint records')
    return ''.join(str(i) for i in sorted(range(5), key=lambda i:values[i]))


def shape(text, table):
    return ''.join(str(table.index(c)) for c in text)


def refs(obj, sh):
    return {off:(kind,obj.syms[s][2],delta) for off,(kind,s,delta) in
            sorted(obj.relocations(sh).items())}


def inventory(obj):
    names = {sh:symbols[0] for symbols,sh,p,n in obj.functions()}
    bodies = {sh:obj.section(sh) for sh in names}
    entry, = [sh for sh in names if len(bodies[sh])==86 and 'txsym4main' in names[sh]]
    label = refs(obj,entry)
    require(list(label)==list(range(3,72,17)) and all(k==2 and d==-4
            for k,_,d in label.values()),'main typed reference order')
    constructors = [sh for _,sh,_ in label.values()]
    codes,tables,callbacks,offsets = [],[],[],[]
    for tag,ctor in enumerate(constructors):
        require('13new_unchecked' in names[ctor], 'upstream constructor')
        (k,sh), = [(k,q) for k,(kind,q,d) in refs(obj,ctor).items()
                   if '10initialize' in names.get(q,'') and kind==4 and d==-4]
        if names[ctor].startswith('_R'):
            require(TYPES[tag] in names[ctor] and TYPES[tag] in names[sh], 'v0 constructor types')
        require(len(bodies[sh])==73 and bodies[ctor][k-1:k+4]==b'\xe8'+bytes(4),'direct setter')
        role = refs(obj,sh)
        require([(o,kind,d) for o,(kind,_,d) in role.items()]==[(48,2,-4),(55,2,-4),(64,9,-4)],
                'initializer fields')
        table = role[48][1]
        methods = refs(obj,table)
        require(list(methods)==[24,32] and all(k==1 and d==0 and len(bodies[q])==51
                for k,q,d in methods.values()),'two callback entries')
        codes.append(sh)
        tables.append(table)
        callbacks.append((methods[24][1],methods[32][1]))
        offsets.append(k)
    require(len(set(callbacks))==1 and len({bodies[sh] for sh in codes})==1
            and len({obj.section(t) for t in tables})==1,'single method pair and bodies')
    require([names[q] for q in sorted(codes)]==sorted(names[q] for q in codes),
            'section order differs from symbol order')
    return names,entry,constructors,codes,tables,callbacks[0],offsets


def summarize(data):
    t = u.Object(data)
    names,entry,ctors,codes,tables,methods,offsets = inventory(t)
    require(sorted(codes)==[25,27,29,31,33] and sorted(tables)==[53,58,60,62,64],
            'legacy section inventory')
    text,table = rank(codes),rank(tables)
    invariant = b''.join(t.section(sh) for sh in sorted(codes+tables+list(methods)))
    for sh in sorted(codes+list(methods)):
        f = t.frame(sh,0)
        require(f['lsda'] is None and f['personality'] is None,'local cleanup')
        invariant += f['cfa'] + f['cie']
    return rank(ctors),text,table,shape(text,table),digest(invariant),digest(data)


def invoke(folder, deps, index, link):
    folder.mkdir(exist_ok=True)
    shutil.copyfile(HERE/'probe.rs',folder/'probe.rs')
    args = ['rustc','+1.95.0','--edition=2024','--crate-name','txsym','-Copt-level=3',
            '-Ccodegen-units=1','-Coverflow-checks=yes','-L','dependency='+str(deps)]
    for name in ['alloy_consensus','alloy_primitives']:
        path, = sorted(deps.glob('lib'+name+'-*.rlib'))
        args.extend(['--extern',name+'='+str(path)])
    args.append('-Csymbol-mangling-version=v0' if index=='v0' else f'-Cmetadata=trial{index}')
    subprocess.run(args+['--emit=obj,link' if link else '--emit=obj','probe.rs'],cwd=folder,check=True)
    return (folder/'txsym.o').read_bytes()


def pairs(rows):
    groups = defaultdict(list)
    for i,row in enumerate(rows):
        groups[row[3]].append(i)
    for k in sorted(groups):
        for a,b in combinations(groups[k],2):
            if all(c!=d for c,d in zip(rows[a][1],rows[b][1])):
                yield a,b


def main():
    ap = ArgumentParser()
    ap.add_argument('deps',type=Path)
    ap.add_argument('out',type=Path)
    opts = ap.parse_args()
    deps = opts.deps.resolve()
    out = opts.out.resolve()
    out.mkdir()
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    for name in ['alloy_consensus','alloy_primitives']:
        path, = sorted(deps.glob('lib'+name+'-*.rlib'))
        print(path.name,digest(path.read_bytes()),flush=True)
    print('probe.rs',digest((HERE/'probe.rs').read_bytes()),flush=True)
    rows = []
    with (out/'trials.tsv').open('w') as f:
        print('trial','constructors','text','tables','shape','invariant','object',sep='\t',file=f)
        for i in range(COUNT):
            row = summarize(invoke(out/'tmp',deps,i,False))
            rows.append(row)
            print(i,*row,sep='\t',file=f,flush=True)
            if i%128==127:
                print(i+1,'objects','distinct orders',*[len({x[k] for x in rows})
                        for k in range(4)],'invariants',len({x[4] for x in rows}),flush=True)
    a,b = next(pairs(rows))
    print('first disjoint pair in lexicographic shape order',a,b,rows[a][:4],rows[b][:4])
    for i in [a,b,'v0']:
        body = invoke(out/str(i),deps,i,True)
        if i!='v0':
            require(summarize(body)==rows[i], 'object changed during link')
        else:
            inventory(u.Object(body))
        print(i,digest(body),digest((out/str(i)/'txsym').read_bytes()))
    print('trials.tsv',digest((out/'trials.tsv').read_bytes()))


if __name__=='__main__':
    main()
