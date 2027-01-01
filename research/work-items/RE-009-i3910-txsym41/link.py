#!/usr/bin/env python3
"""Resolve a disjoint pair of typed probes through a symbol-bearing link for every shape."""
from argparse import ArgumentParser
from collections import Counter
import csv
import json
from pathlib import Path
from struct import iter_unpack, unpack_from

import unwind_compare_115 as u
from sweep import COUNT, TYPES, digest, inventory, invoke, pairs, rank, require, shape, summarize


def encode(row):
    return (json.dumps(row,sort_keys=True,indent=1)+'\n').encode()


def edge(b,a,k):
    return a+k+4+unpack_from('<i',b,k)[0]


def contents(image, section):
    s = image.secs[section]
    return image.data[s['offset']:s['offset']+s['size']]


def read(image,section,va,n):
    begin = image._offset(section,va)
    return image.data[begin:begin+n]


def capture(data, pie):
    obj = u.Object(data)
    names,entry,ctors,initial,tables,methods,fields = inventory(obj)
    link = u.Image(pie)
    base = link.secs['.eh_frame_hdr']['address']
    index = contents(link,'.eh_frame_hdr')
    require(index[:4].hex()=='011b033b','binary search header')
    ids = {a+base:(base+12+8*i,b+base) for i,(a,b) in enumerate(iter_unpack('<ii',index[12:]))}
    relatives = {v:add for v,kind,add in iter_unpack('<QQq',contents(link,'.rela.dyn')) if kind==8}
    def va(sh):
        return link.symbols[names[sh]]
    def code(sh):
        b = link.body(va(sh),len(obj.section(sh)))
        raw,holes = obj.body(sh,0,len(b))
        require(u.same_code(raw,holes,b), 'ELF object outside RELA')
        return b
    def location(q):
        text = read(link,'.data.rel.ro',q,24)
        n,line,column = unpack_from('<QII',text,8)
        start = relatives[q]
        name = read(link,'.rodata',start,n)
        require(name.endswith(b'/library/std/src/sync/once.rs') and line==219,'Once Location')
        return dict(address=q, raw=text.hex(), file_va=start, path=name.decode(), line=line, column=column)
    manifest = {}
    inventory_rows = []
    for sh in sorted(initial+list(methods)):
        a = va(sh)
        off,fde = ids[a]
        f,g = obj.frame(sh,0),link.frame(a)
        require(not u.differences(f,g) and g['fde']==fde and g['range']==len(code(sh)),
                'full probe unwind')
        blob = link._record_bytes(fde)
        role = 'setter' if sh in initial else 'callback'
        manifest[a] = dict(role=role,raw=code(sh).hex(),fde=fde,physical=blob.hex(),row=off,
                           index=read(link,'.eh_frame_hdr',off,8).hex(),
                           cie=g['cie_va'],cie_raw=g['cie'].hex())
        inventory_rows.append(dict(section=sh,role=role,name=names[sh],va=a,
                            raw=obj.section(sh).hex(),cfa=f['cfa'].hex(),cie=f['cie'].hex(),
                            refs=[[k,kind,add,obj.symbol(s)] for k,(kind,s,add) in
                                  sorted(obj.relocations(sh).items())]))
    vt = []
    links = []
    main = code(entry)
    for tag,(ctor,sh,tab,k) in enumerate(zip(ctors,initial,tables,fields,strict=True)):
        require(edge(main,va(entry),3+17*tag)==va(ctor)
                and edge(code(ctor),va(ctor),k)==va(sh),'typed caller to setter')
        a = va(sh)
        b = code(sh)
        v,l,g = (edge(b,a,i) for i in (48,55,64))
        require('4Once4call' in link.slots[g] and list(map(va,methods))==
                [relatives[v+24],relatives[v+32]], 'linked Once and callback slots')
        raw = read(link,'.data.rel.ro',v,40)
        require(raw==obj.section(tab) and len(raw)==40,'link table bytes')
        manifest[a].update(table=v,table_raw=raw.hex(),methods=list(map(va,methods)),
                           location=location(l),once_slot=g,once=relatives[g])
        vt.append(v)
        links.append(dict(tag=tag,kind=TYPES[tag],caller=va(ctor),name=names[ctor],
                          field=k,section=ctor,callee=a,vtable=v,call_bytes=code(ctor)[k-1:k+4].hex(),
                          caller_sha256=digest(code(ctor))))
    for sh in methods:
        b = code(sh)
        a = va(sh)
        l,g = (edge(b,a,k) for k in (41,47))
        require('13unwrap_failed' in link.slots[g],'callback panic')
        manifest[a].update(location=location(l),panic_slot=g,panic=relatives[g])
    require(rank(ctors)==rank(list(map(va,ctors))) and rank(tables)==rank(vt)
            and rank(initial)==rank(list(map(va,initial))),'orders survived link')
    return dict(artifact_sha256=digest(pie),object_sha256=digest(data),
                labels=links,sections=inventory_rows,main=main.hex(),main_va=va(entry),
                observations=manifest,observation_sha256=digest(encode(manifest)))


def read_rows(path):
    with path.open() as f:
        rows = list(csv.reader(f,delimiter='\t', strict=True))[1:]
    require(len(rows)==COUNT and [int(row[0]) for row in rows]==list(range(COUNT)),'trial range')
    return [tuple(row[1:]) for row in rows]


def main():
    ap = ArgumentParser()
    ap.add_argument('deps',type=Path)
    ap.add_argument('out',type=Path)
    args = ap.parse_args()
    out = args.out.resolve()
    deps = args.deps.resolve()
    rows = read_rows(out/'trials.tsv')
    chosen = {}
    for a,b in pairs(rows):
        chosen.setdefault(rows[a][3],(a,b))
    require(len(chosen)==120,'all 120 shapes')
    extras = [i for i,row in enumerate(rows) if row[3]=='34120']
    selected = {j for pair in chosen.values() for j in pair}
    observed, samples = {},{}
    for pos,i in enumerate(sorted(selected.union(extras))+['v0']):
        folder = out/'link'
        blob = invoke(folder,deps,i,True)
        if i!='v0':
            require(summarize(blob)==rows[i], 'object or section order changed during link')
        r = capture(blob,(folder/'txsym').read_bytes())
        observed[i] = (r['observation_sha256'],r['artifact_sha256'],r['object_sha256'])
        if i in extras or i in chosen['01234'] or i=='v0':
            samples[i] = r
        if (pos+1)%30==0:
            print(pos+1,'symbol-bearing links checked',flush=True)
    stats = Counter()
    with (out/'pairs.tsv').open('w') as f:
        print('shape','a','b','scope_a','scope_b','pie_a','pie_b',sep='\t',file=f)
        for key,(a,b) in chosen.items():
            x,y = observed[a],observed[b]
            stats['equal' if x[0]==y[0] else 'different'] += 1
            print(key,a,b,x[0],y[0],x[1],y[1],sep='\t',file=f)
    print('pair results',stats)
    print('scope 34120',[(str(i),rows[i][1],observed[i][0]) for i in extras])
    (out/'links.json').write_bytes(encode({str(i):r for i,r in samples.items()}))
    for name in ['links.json','pairs.tsv']:
        print(name,digest((out/name).read_bytes()))


if __name__=='__main__':
    main()
