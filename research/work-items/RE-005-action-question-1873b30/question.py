"""Distinguish three Unvalidated instantiations by their other callers."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-address-24257f0'))
from address import ROWS, READER, VT, compare, digest, encode, frame, link, original, require, rust, scope, uw

# Independent first fields. Each descriptor is 44 bytes before the call displacement.
ANCHORS = {0x18400c0: (85, 'SettleQuestionArgs', 3),
           0x183f9a0: (88, 'SettleOutcomeArgs', 5),
           0x184dd60: (85, 'RegisterTokensAndOutcomeArgs', 3),
           0x184e680: (85, 'RegisterTokensAndQuestionArgs', 4)}
CALLERS = {0x1873b30: 87, 0x1873cb0: 80, 0x1873e10: 80, 0x1873f70: 87, 0x1871340: 82}
FMT = 0x25eb470


def extract(root):
    index = defaultdict(list)
    for path in sorted((root/rust.TRIPLE/'release/deps').glob('direct-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for name, code, refs in rust.read_object(path)[0]:
                index[name].append((path, code, refs))

    objects = {}
    def definition(name, path=None):
        (p, code, refs), = [row for row in index[name] if path is None or row[0] == path]
        if p not in objects:
            obj = uw.Object(p.read_bytes())
            objects[p] = obj, {s:(i,o,n) for names,i,o,n in obj.functions() for s in names}, scope(p)
        obj, syms, bindings = objects[p]
        if path is None:
            require(bindings[name] == {1}, 'reader scope')
        i,o,n = syms[name]
        fields = [f for f,_ in refs]
        require(obj.body(i,o,n) == (code,tuple((f['offset'],4) for f in fields)), 'object')
        fr = obj.frame(i,o)
        require(fr['range'] == n and fr['lsda'] is None, 'frame')
        sh,start,end,(cie,_),back = obj._sites[i,o]
        row = dict(code=code.hex(), fields=fields, fde_offset=start, cie_offset=back,
                   fde=obj.section(sh)[start:end].hex(), cie=cie.hex(),
                   personality=fr['personality'], lsda=None)
        print('source', digest(obj.data), name)
        return row, (obj,i,o,p), refs

    # Keep each direct monomorphization separate by its invalid_length symbol.
    groups = defaultdict(dict)
    for name, rows in index.items():
        if '9visit_seq' not in name:
            continue
        for path, code, refs in rows:
            if len(refs)<4 or refs[0][1][0]!='strings':
                continue
            desc = bytes.fromhex(refs[0][1][1][0])
            parents = [h for h in CALLERS if rust.short(name)==ROWS[h]['symbol']
                       and code==original(ROWS[h]) and [f for f,_ in refs]==ROWS[h]['relocations']]
            controls = [h for h,(_,label,n) in ANCHORS.items()
                        if desc==f'struct {label} with {n} elements'.encode() and label in name]
            if not (parents or controls):
                continue
            h, = parents + controls
            f,(k,err) = refs[2]
            g,(t,reader) = refs[3]
            require(k==t=='symbol' and f['kind']==g['kind']==4 and 'invalid_length' in err
                    and 'Unvalidated$LT$T$GT$$GT$11deserialize' in reader, 'sequence calls')
            if h in CALLERS:
                require(g['offset']==CALLERS[h], 'first field')
                for (_, (kind,val)), (expected,prior) in zip(refs,ROWS[h]['refers'],strict=True):
                    if expected=='strings':
                        require((kind,val)==('strings',prior), 'variant identity')
                    if expected=='symbol':
                        require(kind=='symbol' and rust.short(val)==prior, 'callee role')
                row,_,_ = definition(name,path)
            else:
                row = dict(size=len(code), sha256=digest(code), offset=g['offset'], descriptor=desc.hex())
            require(h not in groups[err] and scope(path)[reader]=={1}, 'duplicate or private')
            groups[err][h] = reader,row
            print(hex(h), len(code), g['offset'], reader[-18:], desc.decode())

    builds = []
    for group in groups.values():
        require(group.keys()==CALLERS.keys() | ANCHORS.keys(), 'incomplete family')
        names = list(dict.fromkeys(group[h][0] for h in ANCHORS))
        require(len(names)==3, 'reader count')
        methods, tables, readers = set(), set(), []
        for name in names:
            row,(obj,i,o,path),refs = definition(name)
            require(bytes.fromhex(row['code'])==original(READER) and row['fields']==READER['relocations'],
                    'wrapper shape')
            kind,sym,add = obj.relocations(i)[o+35]
            j,pos = obj.place((kind,sym,add+4))
            require((kind,add,pos)==(2,-4,0) and obj.section(j)==VT, 'table')
            (off,(kind,sym,add)), = obj.relocations(j).items()
            fmt = obj.symbol(sym)
            require((off,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in fmt, 'method')
            tables.add((path,j))
            methods.add((fmt,path))
            readers.append(row)
        require(len(tables)==3, 'table sharing')
        (fmt,path), = methods
        method,_,refs = definition(fmt,path)
        require(bytes.fromhex(method['code'])==original(ROWS[FMT]) and
                method['fields']==ROWS[FMT]['relocations'] and
                refs[0][1]==('bytes',b'tuple struct Unvalidated'.hex()), 'Expected text')
        builds.append(dict(readers=readers, method=method,
                           sites={h:dict(reader=names.index(group[h][0]), **group[h][1])
                                  for h in [*ANCHORS,*CALLERS]}))
    require(len(builds)==2, 'direct alternatives')
    return dict(target_sha256=rust.SHA, builds=sorted(builds,key=encode))


def normalized(build):
    copy = json.loads(encode(build))
    for row in [*copy['readers'],copy['method'],*(copy['sites'][str(h)] for h in CALLERS)]:
        row.pop('fde_offset')
        row.pop('cie_offset')
        row['fde'] = row['fde'][:8]+row['fde'][16:]
    return encode(copy)


def run(data):
    require(data['target_sha256']==rust.SHA, 'input')
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    first,second = data['builds']
    require(normalized(first)==normalized(second), 'alternative drift')
    sites = {int(h):r for h,r in first['sites'].items()}
    evidence = {}
    bindings = {}
    def descriptor(h,o,text):
        d = im.operand(h,o)
        p = im.pointers[d]
        require(im.at(d+8,8)==struct.pack('<Q',len(text)) and im.at(p,len(text))==text, 'descriptor')
        return [d,p,text.decode()]

    for h,(off,label,n) in ANCHORS.items():
        b = im.body(h)
        text = bytes.fromhex(sites[h]['descriptor'])
        require(text==f'struct {label} with {n} elements'.encode(), 'anchor identity')
        desc = descriptor(h,off-44,text)
        require(b[off-47:off-44]==bytes.fromhex('488d15') and im.operand(h,off-37)==0x641ce90
                and b[off-31]==b[off-1]==0xe8 and im.operand(h,off-30)==0x17fbb40
                and b[off-6:off-1]==bytes.fromhex('488d7c2410'), 'first field')
        a = im.operand(h,off)
        require(bindings.setdefault(sites[h]['reader'],a)==a and sites[h]['size']!=len(b), 'witness')
        print('anchor',hex(h),off,hex(a),desc[2],sites[h]['size'],len(b))
        evidence[h] = dict(end=im.ends[h], sha256=digest(b), prefix=b[:off+4].hex(),
                           descriptor=desc, offset=off, destination=a)
    require(bindings=={0:0x25d5180,1:0x25d5480,2:0x25d53e0}, 'witness partition')
    records = []
    def place(h,row,dest):
        b = bytes.fromhex(row['code'])
        raw,r = link(im,h,b,row['fields'],dest,kinds=(2,4,9))
        print(hex(h),hex(im.ends[h]),r['before']['raw_equal_bytes'],
              r['before']['equal_non_relocation_bytes'],r['after']['raw_equal_bytes'])
        records.append(r)
        return raw,r
    for h,o in CALLERS.items():
        row = sites[h]
        require(bytes.fromhex(row['code'])==original(ROWS[h]) and row['fields']==ROWS[h]['relocations'],
                'prior caller')
        text, = {bytes.fromhex(v[0]) for k,v in ROWS[h]['refers'] if k=='strings'}
        desc = [descriptor(h,f['offset'],text) for f,(k,v) in zip(row['fields'],ROWS[h]['refers'],strict=True)
                if k=='strings']
        a = bindings[row['reader']]
        raw,r = place(h,row,{o:a})
        r['descriptors'] = desc
        for bad in set(bindings.values())-{a}:
            wrong = bytearray(raw)
            struct.pack_into('<i',wrong,o,bad-h-o-4)
            require(not compare(wrong,im.body(h),r['relocations'])['relocation_qualified'], 'wrong reader')
        print('first',o,hex(a),desc[0][2])
    groups = json.loads((HERE.parent/'RE-005-action-decoder-peers-2416260'/'objects.json').read_bytes())['groups']
    control, = [s for keys,s in groups if any(k[:4]==[24,'direct','',4] for k in keys)
                and [0x1873b30,CALLERS[0x1873b30]] in s]
    require(all([h,o] in control for h,o in CALLERS.items()), 'Token control')
    tables = {}
    for i,a in bindings.items():
        table = im.operand(a,35)
        require(im.at(table,32)==VT and not any(table+k in im.pointers for k in (0,8,16))
                and im.pointers[table+24]==FMT, 'reader vtable')
        tables[a] = table
        place(a,first['readers'][i],{})
    require(len(set(tables.values()))==3, 'merged tables')
    place(FMT,first['method'],{})
    text = b'tuple struct Unvalidated'
    require(im.at(im.operand(FMT,14),len(text))==text, 'formatter')
    frames = []
    for build in data['builds']:
        pairs = [(h,build['sites'][str(h)]) for h in CALLERS]
        pairs.extend((a,build['readers'][i]) for i,a in bindings.items())
        pairs.append((FMT,build['method']))
        frames.append([frame(node,r,h) for h,r in pairs])
    print('extents',len(records),'distinct sources',len({r['prior_sha256'] for r in records}),
          'size',sum(r['end']-r['start'] for r in records))
    return dict(target_sha256=rust.SHA, anchors=evidence, control=control, records=records,
                tables=tables, method=FMT, literal=im.operand(FMT,14), frames=frames)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'objects.json'
    if args.objects:
        fresh = extract(args.objects)
        replay = encode(run(json.loads(encode(fresh))))
        if args.write:
            path.write_bytes(encode(fresh))
        saved = json.loads(path.read_bytes())
        require(sorted(map(normalized,fresh['builds']))==sorted(map(normalized,saved['builds'])), 'object drift')
    result = encode(run(json.loads(path.read_bytes())))
    if args.objects:
        require(replay==result,'replay drift')
    print(rust.SHA,digest(path.read_bytes()),digest(result))
    path = HERE/'comparison.json'
    if args.write:
        path.write_bytes(result)
    require(result==path.read_bytes(),'comparison drift')
