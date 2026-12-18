"""RE-005 #3912. Follow two candidate User deserializers through Expected::fmt."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ADDRESS = HERE.parent/'RE-005-action-address-24257f0'
sys.path.insert(0, str(ADDRESS))
from address import ROWS, READER, VT, compare, digest, encode, frame, link, original, require, rust, scope, uw

CALLERS = {0x1841ce0: 196, 0x186b850: 85}
USER = b'tuple struct User'


def extract(directory):
    functions, shared = defaultdict(list), defaultdict(list)
    for path in sorted((directory/rust.TRIPLE/'release/deps').glob('*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        funcs, data = rust.read_object(path)
        for sym, get in data.items():
            shared[sym].append((path, get))
        if path.name.startswith('direct-'):
            for name, body, refs in funcs:
                functions[name].append((path, body, refs))

    def definition(name, local=None):
        (path, body, refs), = [r for r in functions[name] if local is None or r[0] == local]
        if local is None:
            require(scope(path)[name] == {1}, 'external definition')
        obj = uw.Object(path.read_bytes())
        i, o, size = next((i,o,n) for names,i,o,n in obj.functions() if name in names)
        fields = [f for f,_ in refs]
        require(obj.body(i,o,size) == (body,tuple((f['offset'],4) for f in fields)), 'object disagreement')
        fr = obj.frame(i,o)
        require(fr['range'] == size and fr['lsda'] is None, 'unwind')
        sh, start, end, (cie,_), back = obj._sites[i,o]
        print('object', digest(obj.data), name)
        row = dict(code=body.hex(), fields=fields, fde_offset=start, cie_offset=back,
                   fde=obj.section(sh)[start:end].hex(), cie=cie.hex(),
                   personality=fr['personality'], lsda=None)
        return row, {f['offset']:r for f,r in refs}, (obj,i,o,path)

    def literal(ref):
        kind, sym = ref
        (path,get), = shared[sym]
        k, data = get(-4)
        require(kind=='symbol' and scope(path)[sym]=={1} and k=='bytes', 'literal definition')
        print('literal', digest(path.read_bytes()), sym, data)
        return data

    groups = defaultdict(dict)
    for a, off in CALLERS.items():
        prior = ROWS[a]
        for name, entries in functions.items():
            if rust.short(name) != prior['symbol']:
                continue
            for path, body, refs in entries:
                if body != original(prior):
                    continue
                row, operands, (obj,i,o,_) = definition(name, path)
                kind, reader = operands[off]
                require(row['fields']==prior['relocations'] and kind=='symbol' and
                        'vote_global..User$GT$11deserialize' in reader and scope(path)[reader]=={1},
                        'User edge')
                for f, (k, v) in zip(prior['relocations'],prior['refers'],strict=True):
                    pos = f['offset']
                    t, val = operands[pos]
                    if pos == off:
                        continue
                    if k == 'strings':
                        require((t,val)==(k,v), 'changed error string')
                    if k == 'symbol':
                        require(t=='symbol' and rust.short(val)==v, 'changed peer symbol')
                    if k == 'data':
                        if t=='data':
                            kind,j,add = obj.relocations(i)[pos+o]
                            sh, start = obj.place((kind,j,add+4))
                            (field,(typ,method,delta)), = obj.relocations(sh).items()
                            require((kind,add,start,field,typ,delta)==(2,-4,0,24,1,0) and
                                    obj.section(sh)==struct.pack('<4Q',0,16,8,0) and
                                    'Expected$GT$3fmt' in obj.symbol(method), 'caller vtable')
                        else:
                            require(t=='symbol' and val.startswith('anon.'), 'location')
                            (source,_), = shared[val]
                            unit = uw.Object(source.read_bytes())
                            (sh,) = [sh for key,typ,sh,at,size in unit.syms if sh and unit.text(key)==val
                                     and (typ,at,size)==(1,0,24)]
                            (field,(typ,sym,add)), = unit.relocations(sh).items()
                            _,_,sec,start,_ = unit.syms[sym]
                            _,n,line,col = struct.unpack('<QQII',unit.section(sh))
                            filename = unit.section(sec)[start+add:start+add+n]
                            require((field,typ)==(0,1) and filename.endswith(b'src/de/value.rs'), 'panic site')
                            row['location'] = [line,col]
                require(a not in groups[reader], 'multiple caller definitions')
                groups[reader][a] = row
    require(len(groups)==2, 'two object alternatives')
    builds = []
    for name, callers in groups.items():
        require(callers.keys()==CALLERS.keys(), 'caller pair')
        reader, refs, (obj,i,o,path) = definition(name)
        require(reader['fields']==READER['relocations'] and
                bytes.fromhex(reader['code'])==original(READER), 'reader shape')
        kind, sym, add = obj.relocations(i)[o+35]
        j, pos = obj.place((kind,sym,add+4))
        require((kind,add,pos)==(2,-4,0) and obj.section(j)==VT, 'vtable')
        (off,(kind,sym,add)), = obj.relocations(j).items()
        fmt = obj.symbol(sym)
        require((off,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in fmt, 'method')
        method, fs, _ = definition(fmt, path)
        require(method['fields']==[dict(offset=14,width=4,kind=2,addend=-4)], 'fmt field')
        k, custom = refs[101]
        require(k=='symbol' and rust.short(custom)==READER['refers'][-1][1] and
                scope(path)[custom]=={1}, 'custom reference')
        error, targets, _ = definition(custom)
        require(all(k=='symbol' for k,_ in targets.values()), 'custom calls')
        for off in (57,79):
            require(rust.short(refs[off][1])==READER['refers'][1 if off==57 else 2][1], 'display')
        builds.append(dict(callers=callers, reader=reader, method=method, vtable=VT.hex(),
                           error=error, targets=targets, text=literal(fs[14]), template=literal(refs[91])))
    return dict(target_sha256=rust.SHA, builds=sorted(builds,key=encode))


def run(data):
    require(data['target_sha256']==rust.SHA, 'digest')
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    prior = json.loads((ADDRESS/'comparison.json').read_bytes())
    first, second = data['builds']
    for k in ('reader','method','error','callers'):
        x,y = first[k],second[k]
        for r,s in ([(x[a],y[a]) for a in x] if k=='callers' else [(x,y)]):
            require(r['code']==s['code'] and r['fields']==s['fields'], 'alternatives')
    for build in (first,second):
        require(bytes.fromhex(build['text'])==USER and build['vtable']==VT.hex()
                and build['template']==READER['refers'][3][1], 'compiled constants')
    reader, method, error = (first[key] for key in ('reader','method','error'))
    b = lambda row: bytes.fromhex(row['code'])
    def matches(row):
        return sorted(a for a,e in im.ends.items() if 0x1400000<=a<0x2624460 and
                      e-a==len(b(row)) and compare(b(row),im.body(a),row['fields'])['relocation_qualified'])
    hits = matches(reader)
    require(len(hits)==85 and hits==[r['start'] for r in prior['candidates']], 'reader census')
    possible = []
    for a in hits:
        table = im.operand(a,35)
        m = im.pointers.get(table+24)
        if not m or im.ends.get(m)!=m+25 or any(table+j in im.pointers for j in (0,8,16)):
            continue
        if im.at(table,32)!=VT or not compare(b(method),im.body(m),method['fields'])['relocation_qualified']:
            continue
        p = im.operand(m,14)
        if im.at(p,len(USER))==USER:
            possible.append((a,table,m,p))
    (a,table,m,p), = possible
    require((a,table,m,p)==(0x24a5980,0x6430710,0x24a7e30,0x7c80ab), 'User')
    print('unique',len(hits),*(hex(h) for h in possible[0]),USER)
    # Use only other readers in this local family. Do not read the User operands being predicted.
    peers = [h for h in hits if 0x2400000<=h and h!=a]
    evidence = [[h,*(im.operand(h,o) for o in (57,79,91,101))] for h in peers]
    (display,ref,template,custom), = set(tuple(r[1:]) for r in evidence)
    candidates = matches(error)
    require(len(peers)>=3 and custom in candidates and
            im.at(template,len(bytes.fromhex(first['template'])))==bytes.fromhex(first['template']),
            'custom peer selection')
    print('other readers',len(peers),'common',*(hex(x) for x in evidence[0][1:]),
          'custom alternatives',*[hex(x) for x in candidates])
    expected = HERE.parent/'RE-005-action-expected-180f630'
    anchors = json.loads((expected/'comparison.json').read_bytes())['predictions']
    (vt, loc), = {(r['anchors']['vtable'],r['anchors']['location']) for h,r in anchors.items()
               if int(h) not in CALLERS}
    require(all((r['anchors']['vtable'],r['anchors']['location'])==(vt,loc)
                for r in anchors.values()), 'disagreeing peers')
    require(im.at(vt,24)==struct.pack('<3Q',0,16,8) and im.pointers[vt+24]==0x5c4f180, 'Expected')
    n,line,col = struct.unpack('<QII',im.at(loc+8,16))
    require(im.at(im.pointers[loc],n).endswith(b'src/de/value.rs') and
            all(row['location']==[line,col] for group in data['builds'] for row in group['callers'].values()),
            'panic source')
    records = []
    witnesses = {}
    def place(h, row, dest):
        placed, result = link(im,h,b(row),row['fields'],dest,kinds=(2,4,9))
        print(hex(h),hex(result['end']),result['before']['raw_equal_bytes'],
              result['before']['equal_non_relocation_bytes'],result['after']['raw_equal_bytes'],
              'left',[f['offset'] for f in result['relocations']])
        records.append(result)
        return placed,result
    for h,o in CALLERS.items():
        row = first['callers'][str(h)]
        require(b(row)==original(ROWS[h]) and row['fields']==ROWS[h]['relocations'], 'prior code')
        slices, tables, location = {0x1841ce0: ((32,156,319),(39,163,326),434),
                                    0x186b850: ((41,225),(48,232),390)}[h]
        text, = {bytes.fromhex(v[0]) for k,v in ROWS[h]['refers'] if k=='strings'}
        descriptor, = [q for q,d in im.pointers.items() if vt<q<vt+0x3000 and
                       im.at(q+8,8)==struct.pack('<Q',len(text)) and im.at(d,len(text))==text]
        print('descriptor',hex(descriptor),text)
        functions = {}
        for f,(k,v) in zip(row['fields'],ROWS[h]['refers'],strict=True):
            if k!='symbol' or f['offset']==o:
                continue
            sites = [[q,g['offset'],im.operand(q,g['offset'])] for q in sorted(map(int,anchors))
                     if q not in CALLERS for g,(t,w) in zip(ROWS[q]['relocations'],ROWS[q]['refers'],strict=True)
                     if (t,w)==(k,v) and g['kind']==f['kind']]
            if len({q for q,_,_ in sites})>=2:
                target, = {d for _,_,d in sites}
                functions[f['offset']] = target
                witnesses[v] = sites
        placed,result = place(h,row,{o:a, location:loc, **functions, **dict.fromkeys(slices,descriptor),
                                     **dict.fromkeys(tables,vt)})
        for bad in (0x24257f0,0x241e100):
            wrong = bytearray(placed)
            struct.pack_into('<i',wrong,o,bad-h-o-4)
            require(not compare(wrong,im.body(h),result['relocations'])['relocation_qualified'], 'wrong wrapper')
    place(m,method,{14:p})
    place(a,reader,{35:table,57:display,79:ref,91:template,101:custom})
    place(custom,error,{})
    frames = []
    for build in data['builds']:
        rows = [(h,build['callers'][str(h)]) for h in CALLERS]
        rows.extend([(m,build['method']),(a,build['reader']),(custom,build['error'])])
        frames.append([frame(node,r,h) for h,r in rows])
    return dict(target_sha256=rust.SHA, witnesses=witnesses, peers=evidence, custom_candidates=candidates,
                frames=frames, records=records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'objects.json'
    if args.objects:
        data = encode(extract(args.objects))
        if args.write:
            path.write_bytes(data)
        # Cargo paths can change symbol hashes and the ordering of .eh_frame.
        # Check every fresh frame with its actual back-pointer before comparison.
        fresh = encode(run(json.loads(data)))

        def normalized(raw):
            x = json.loads(raw)
            for build in x['builds']:
                for r in [*build['callers'].values(),build['method'],build['reader'],build['error']]:
                    r.pop('fde_offset')
                    r.pop('cie_offset')
                    r['fde'] = r['fde'][:8]+r['fde'][16:]
            return sorted(encode(b) for b in x['builds'])
        require(normalized(data)==normalized(path.read_bytes()), 'object drift')
    print(rust.SHA,digest(path.read_bytes()))
    output = encode(run(json.loads(path.read_bytes())))
    if args.objects:
        require(fresh==output, 'placement drift')
    path = HERE/'comparison.json'
    if args.write:
        path.write_bytes(output)
    require(output==path.read_bytes(),'replay drift')
    print(path.name,digest(output))
