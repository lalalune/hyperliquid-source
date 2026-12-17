"""Bind the two checkpoint listing Error views to concrete compiler methods."""
import json
import runpy
import sys
from pathlib import Path

objects = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                             'listing-error-drop/check.py'))['objects']
from check import SHA256, compare, dest, load_image, require, sha

offsets = [0,24,32,40,48,56,64,72,80]
targets = [
    [0x14c4d00,0x5ca5610,0x5ca84b0,0x63f8f38,0x5ca8760,0x14c5950,0x14c5750,0x5ca8730,0x14c58a0],
    [0x14c5540,0x14cd240,0x14cd390,0x63f9bf8,0x14cd380,0x14c5a40,0x14c5760,0x14c5780,0x14c58d0],
]


def extract(folder, boxed):
    role = 'object_boxed17' if boxed else 'object_ref17'
    (o,s), = [(o,s) for o in objects(folder) for s in o.functions if role in s]
    (field,k,a,(_,table,pos)), = o.edges(s)
    require((field,k,a,pos) == (7-boxed,2,-4,0), 'accessor')
    slots = list(o.edges(table))
    require([(n,k,a,r[2]) for n,k,a,r in slots] ==
            [(n,1,0,0) for n in offsets], 'Error relocs')
    sub = slots[3][3][1]
    require(list(o.edges(sub)) == [slots[0],(24,1,0,slots[2][3])], 'Display relocs')
    methods = {}
    for off,_,_,(name,sec,_) in slots:
        if off == 40:
            continue
        expected = {0:'drop_in_place',24:'Debug',32:'Display',48:'source',
                    56:'type_id',64:'description',72:'cause',80:'provide'}[off]
        require(expected in name, 'method role')
        if off == 0 or (not boxed and off in [24,32,48,72]):
            continue
        label,b,refs = o.functions[sec]
        data = []
        for n,k,a,(symbol,d,start) in o.edges(sec):
            size = {56:16,64:40}.get(off,0)
            data.append((n,k,a,symbol.split('17h')[0] if not size else expected,
                         o.data[d][start:start+size] if size else b''))
        require(refs == [x[:3] for x in data], 'method RELA')
        methods[off] = label.split('17h')[0], b, data
    return o.functions[s][1], o.data[table], o.data[sub], methods


im = load_image()
rel = im.relative()
print('RE-009 Linux x86-64 #115', SHA256, sys.version.split()[0])


def read(v,n):
    p = im.offset(v)
    return im.blob[p:p+n]


def body(v):
    return read(v,im.exact_fde(v)[1]-v)


rows = []
ctor = 0x14cc070
root = dest(body(ctor),ctor,8)
require(root == 0x63fa3a8 and rel[root] == 0x14cb850, 'listing error')
for i,t in enumerate([0x63f8f58,0x63f9c18]):
    src = extract(sys.argv[1],i)
    require(src == extract(sys.argv[2],i), 'build drift')
    entry,raw,display,methods = src
    va = rel[root+8+i*8]
    x = body(va)
    require(va == [0x14cb640,0x14cb900][i] and dest(x,va,7-i) == t and
            entry == x[:-5]+bytes(4)+x[-1:], 'view')
    print('accessor',hex(va),entry.hex(),x.hex())
    sub = rel[t+40]
    for addr,data,fields,expected in [(t,raw,offsets,targets[i]),
                                      (sub,display,[0,24],[rel[t],rel[t+32]])]:
        actual = [rel[addr+n] for n in fields]
        print('table',hex(addr),data.hex(),list(map(hex,actual)))
        require(len(data) == (88 if addr == t else 32) and data == read(addr,len(data))
                and actual == expected and addr+8 not in rel and addr+16 not in rel, 'layout')
        for j in range(len(actual)):
            bad = actual.copy()
            bad[j] ^= 1
            require(bad != expected, 'slot mutation')
    for off,(label,b,refs) in methods.items():
        va = rel[t+off]
        x = body(va)
        print('method',hex(va),off,label,b.hex(),x.hex())
        masks = [dict(offset=n,kind=k,addend=a,width=4) for n,k,a,_,_ in refs]
        metrics = compare(b,x,masks)
        require(metrics['relocation_qualified'], 'method comparison')
        row = dict(start=va,end=va+len(x),source_sha256=sha(b),target_sha256=sha(x),
                   relocations=masks,**metrics)
        rows.append(row)
        require(len(refs) == int(off in (24,56,64)), 'reference count')
        for n,k,a,role,data in refs:
            to = dest(x,va,n)
            row['destination'] = to
            require(a == -4, 'addend')
            if off == 24:
                require(k == 9 and '5debug' in role and to == 0x64dfc18 and
                        rel[to] == 0x14566a0, 'debug')
                print('debug',role,hex(to),hex(rel[to]))
            else:
                size = 16 if off == 56 else 40
                value = read(to,size)
                print('constant',hex(to),data.hex(),value.hex())
                row['data_equal'] = data == value
                require(k == 2 and len(data) == size and
                        to == ([0x451540,0x4511e0][i] if off == 56 else 0x4649a2)
                        and (data != value) == (i == 1 and off == 56), 'data drift')
                if not i and off == 56:
                    down = rel[root+24]
                    require(down == 0x14cbc30 and dest(body(down),down,8) == to, 'downcast')
                    print('downcast',hex(down),body(down).hex())
        for j in range(len(x)):
            bad = bytearray(x)
            bad[j] ^= 1
            require(not compare(b,bad,masks)['relocation_qualified'] or
                    any(dest(bad,va,r[0]) != row['destination'] for r in refs), 'mutation')
require(len(rows) == 10 and sum(r['raw_equal'] for r in rows) == 5, 'totals')
print('byte mutations',sum(r['bytes'] for r in rows),'table mutations',22)
print(json.dumps(rows,sort_keys=True))
