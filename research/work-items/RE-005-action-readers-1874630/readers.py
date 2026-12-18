"""RE-005 #3912. Test wrapper identity across unrelated visitor bodies."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-005-action-question-1873b30'))
from question import ROWS, VT, compare, digest, encode, frame, link, original, require, rust, scope, uw

from cleanup import unwind

PAIR, ASSET, TUPLE = 0x1874630, 0x183d9b0, 0x1816470
NAME, DESCRIPTION = 0x24a3d80, 0x24a3c40
MARGIN, COIN, DECIMAL = 0x25d5650, 0x25d58d0, 0x25d5710
STRING_FMT, GENERIC_FMT = 0x24a7db0, 0x25eb470
EXTRA = {
    0x1837730: 'struct EvmEscrowLimits with 2 elements',
    0x18702e0: 'struct variant VoteGlobalAction::SetEvmBlockDuration with 2 elements',
    0x1870d90: 'struct variant VoteGlobalAction::SetPerpDexDailyPxRange with 2 elements',
    0x1874520: 'struct variant GossipPriorityGasAuctionChange::EnableAndRestart with 2 elements'
}
SITES = {
    0x25d5850: [(0x186f080,178),(0x186ff00,178),(0x1871f10,186),(0x1871f10,239)],
    0x25d50e0: [(0x18700f0,178),(0x1837730,87)],
    0x25d5340: [(0x1837730,204),(0x18702e0,190),(0x1870d90,178),(0x1874520,82)],
    NAME: [(PAIR,110),(ASSET,114),(0x1870ad0,112),(0x1875de0,110)],
    DESCRIPTION: [(PAIR,180),(0x1873cb0,211),(0x1873e10,211)],
    MARGIN: [(ASSET,366),(TUPLE,169)],
    COIN: [(TUPLE,104),(0x1871460,106),(0x1876330,110)],
    DECIMAL: [(ASSET,283),(0x186f8b0,74)]
}
OPTIONS = {
    0x264a850: [(0x180f630,351),(0x186f080,106),(0x186ff00,106),(0x18700f0,106),(0x1871f10,104),(0x1870d90,106)],
    0x2651fa0: [(0x186b9e0,211),(0x186b9e0,302),(0x1870740,290)],
    0x264cf90: [(0x1871460,171),(0x180f630,584),(0x180f630,670),(0x186b9e0,383)],
    0x264fdc0: [(0x1870ad0,190),(0x1870740,372)] + [(0x186f980,o) for o in (130,291,399,506,620,726)]
}
PARENTS = sorted({a for sites in (SITES | OPTIONS).values() for a,_ in sites})
TEXT = {STRING_FMT:b'tuple struct UnvalidatedString', GENERIC_FMT:b'tuple struct Unvalidated'}


def extract(base, control):
    index = defaultdict(list)
    visitors = {}
    units = {}
    for path in sorted((base/rust.TRIPLE/'release/deps').glob('direct-*.direct.*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for name,b,refs in rust.read_object(path)[0]:
            index[name].append((path,b,refs))
            if '9visit_seq' not in name or not refs:
                continue
            for h in PARENTS:
                if h == TUPLE:
                    if 'TupleVisitor' not in name or len(b)!=457:
                        continue
                elif h in EXTRA:
                    if refs[0][1]!=('strings',[EXTRA[h].encode().hex()]):
                        continue
                else:
                    r = ROWS[h]
                    if rust.short(name)!=r['symbol'] or refs[0][1]!=('strings',r['refers'][0][1]):
                        continue
                    require(b==original(r) and [f for f,_ in refs]==r['relocations'], 'caller '+hex(h))
                require(h not in visitors, 'ambiguous visitor')
                visitors[h] = name
    require(sorted(visitors)==PARENTS,'missing callers '+str([hex(h) for h in PARENTS if h not in visitors]))
    rows, groups, expected = {}, defaultdict(list), set()

    def record(h, name, local=None):
        (path,b,refs), = [e for e in index[name] if local is None or e[0]==local]
        if path not in units:
            obj = uw.Object(path.read_bytes())
            units[path] = obj, {s:(i,o,n) for names,i,o,n in obj.functions() for s in names}, scope(path)
            print('unit',digest(obj.data))
        obj,syms,bindings = units[path]
        i,o,n = syms[name]
        fields = [f for f,_ in refs]
        require(obj.body(i,o,n)==(b,tuple((f['offset'],4) for f in fields)), 'body')
        fr = obj.frame(i,o)
        require(fr['range']==n, 'extent')
        sh,begin,end,(cie,_),back = obj._sites[i,o]
        rows[h] = dict(code=b.hex(), fields=fields, symbol=rust.short(name).split('.llvm.')[0],
                       fde_offset=begin, cie_offset=back, fde=obj.section(sh)[begin:end].hex(),
                       cie=cie.hex(), personality=fr['personality'], lsda=fr['lsda'].hex() if fr['lsda'] else None)
        print(hex(h),name,len(b))
        if h in PARENTS and h!=TUPLE:
            text = EXTRA[h].encode().hex() if h in EXTRA else ROWS[h]['refers'][0][1][0]
            slices = [f['offset'] for f,(k,v) in refs if k=='strings' and v==[text]]
            require(slices, 'no descriptor')
            for at in slices:
                kind,s,add = obj.relocations(i)[o+at+7]
                j,pos = obj.place((kind,s,add+4))
                require((kind,add,pos)==(2,-4,0) and obj.section(j)==struct.pack('<4Q',0,16,8,0),
                        'Expected table')
                (slot,(kind,s,add)), = obj.relocations(j).items()
                require((slot,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in obj.symbol(s), 'method')
                expected.add((path,j))
            rows[h].update(slices=slices, text=text)
        for f,(k,v) in refs:
            if k=='symbol' and f['kind'] in (2,4,9):
                require(bindings[v] in ({0},{1}), 'scope')
                groups[(path if bindings[v]=={0} else None,v,f['kind'])].append((h,f['offset']))
        return obj,i,o,path,refs,bindings

    calls = {}
    for h in PARENTS:
        *_,refs,bindings = record(h,visitors[h])
        for f,(k,v) in refs:
            if k=='symbol' and f['kind']==4 and ('11deserialize' in v or '8visit_u8' in v):
                require(bindings[v]=={1},'reader reference')
                calls[h,f['offset']] = v
    require(len(expected)==1, "Expected split")
    if control:
        collapsed, = {calls[site] for a in (NAME,DESCRIPTION) for site in SITES[a]}
        require('UnvalidatedString' in collapsed and calls[ASSET,366]!=calls[TUPLE,169]
                and 'MarginTableId$GT$11deserialize' in calls[ASSET,366], 'control')
        require(calls[0x1871460,171]==calls[0x1870ad0,190], 'option control')
        require(len(rows[0x1837730]['code'])==2*396 and len(rows[0x1874520]['code'])==2*407,
                'control lengths')
        require(calls[0x18700f0,178]==calls[0x186f080,178]==calls[0x1870d90,178]==calls[0x18702e0,190],
                'integer control')
        print('integer control',calls[0x18700f0,178])
        require(len({calls[h,o] for h,o in [(0x180f630,351),(0x180f630,465),(0x186b9e0,211),
                    (0x186b9e0,302)]})==1, 'vault control')
        print('vault and liquidation',calls[0x180f630,351])
        print('collapsed options',calls[0x1871460,171])
        print('collapsed',collapsed,'different margin calls',calls[ASSET,366],calls[TUPLE,169])
        return rows

    tables, methods, symbols = set(), {}, set()
    for a,sites in SITES.items():
        name, = {calls[s] for s in sites}
        obj,i,o,path,_,bindings = record(a,name)
        require(name not in symbols and bindings[name]=={1}, 'reader alias')
        symbols.add(name)
        kind,s,add = obj.relocations(i)[o+35]
        j,pos = obj.place((kind,s,add+4))
        require((kind,add,pos)==(2,-4,0) and obj.section(j)==VT, 'reader table')
        (off,(kind,s,add)), = obj.relocations(j).items()
        method = obj.symbol(s)
        require((off,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in method,'formatter')
        tables.add((path,j))
        m = STRING_FMT if a in (NAME,DESCRIPTION) else GENERIC_FMT
        require(methods.setdefault(m,(path,method))==(path,method),'method split')
        rows[a].update(table=VT.hex(), method=m)
    require(len(tables)==len(SITES) and len(set(methods.values()))==2,'layout')
    for m,(path,method) in methods.items():
        *_,refs,_ = record(m,method,path)
        (field,(k,v)), = refs
        require(k=='bytes' and bytes.fromhex(v)==TEXT[m] and field['offset']==14,'literal')
        rows[m]['text'] = v
    shared = sorted(sorted(g) for g in groups.values() if len({h for h,_ in g})>1)
    return dict(target_sha256=rust.SHA, rows=rows, shared=shared)


def checked_frame(node,r,h):
    # The final record of a unit can have four extra DW_CFA_nop bytes.
    if h in TEXT:
        t = node.fdes[h]
        target = node._record_bytes(t['fde'])
        placed,_ = unwind.place(r,t,node.cies[t['cie']]['personality_slot'])
        if placed!=target:
            require(len(target)==20 and len(placed)==24 and placed[:4]==struct.pack('<I',20)
                    and placed[4:20]==target[4:] and placed[20:]==bytes(4), 'frame padding')
            print('padded frame',hex(h),r['fde'],placed.hex(),target.hex())
            r = dict(r,fde='10000000'+r['fde'][8:40])
    return frame(node,r,h)


def run(data):
    require(data['target_sha256']==rust.SHA, 'target')
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    rows = {int(k):r for k,r in data['rows'].items()}
    require(set(rows)==set(PARENTS)|set(SITES)|set(TEXT), 'extents')
    dest = defaultdict(dict)
    groups = data['shared']
    for addr,sites in (SITES | OPTIONS).items():
        require(sorted(map(list,sites)) in groups, 'symbol class '+hex(addr))
        require({im.operand(h,o) for h,o in sites}=={addr}, 'wrong reader')
        print('class',hex(addr),[(hex(h),o) for h,o in sites])
    # Predict each displacement with the whole subject FDE withheld.
    for group in groups:
        for h,o in group:
            require(o not in dest[h], 'overlap')
            addresses = {im.operand(other,t) for other,t in group if other!=h}
            require(len(addresses)==1, 'peer split '+hex(h)+' '+str(o))
            dest[h][o], = addresses
    # Apply the Expected packet's proximity rule with the subject withheld.
    descriptors = {}
    for h in PARENTS:
        if h==TUPLE:
            continue
        vt, = {im.operand(k,t+7) for k in PARENTS if k not in (h,TUPLE) for t in rows[k]['slices']}
        require(vt==0x641ce90 and im.at(vt,24)==struct.pack('<3Q',0,16,8)
                and im.pointers[vt+24]==0x5c4f180, 'Expected peer')
        text = bytes.fromhex(rows[h]['text'])
        ptr, = [s for s,d in im.pointers.items() if vt<s<vt+0x3000
                and im.at(s+8,8)==struct.pack('<Q',len(text)) and im.at(d,len(text))==text]
        for at in rows[h]['slices']:
            require(at not in dest[h] and at+7 not in dest[h], 'descriptor overlap')
            dest[h][at],dest[h][at+7] = ptr,vt
        descriptors[h] = ptr
    require(len(set(descriptors.values()))==len(PARENTS)-1,'descriptor alias')
    result, tables = [], {}
    for h,r in rows.items():
        b = bytes.fromhex(r['code'])
        fields = r['fields']
        require(len(b)==im.ends[h]-h, 'target size')
        if h in EXTRA:
            text = EXTRA[h].encode()
            refs = [f for f in fields if f['kind']==2 and f['offset'] in r['slices']]
            require(len(refs)==len(r['slices'])==2 and
                    all(rust.refers(im,h,f['offset'],['strings',[text.hex()]]) for f in refs),
                    'extra descriptor')
        elif h in PARENTS and h!=TUPLE:
            require(original(ROWS[h])==b and fields==ROWS[h]['relocations'], 'old caller')
            for f,ref in zip(fields,ROWS[h]['refers'],strict=True):
                if ref[0]=='strings':
                    require(rust.refers(im,h,f['offset'],ref),'target descriptor')
        if h in SITES:
            t = im.operand(h,35)
            m = STRING_FMT if h in (NAME,DESCRIPTION) else GENERIC_FMT
            require(im.at(t,32)==bytes.fromhex(r['table'])==VT and r['method']==m==im.pointers[t+24]
                    and not any(t<=s<t+24 for s in im.pointers), 'target table')
            tables[h] = t
        if h in TEXT:
            txt = bytes.fromhex(r['text'])
            require(im.at(im.operand(h,14),len(txt))==txt==TEXT[h] and
                    struct.unpack_from('<I',b,19)[0]==len(txt),'formatter literal')
        raw,mtr = link(im,h,b,fields,dest[h],kinds=(2,4,9))
        mtr['frame'] = checked_frame(node,r,h)
        if h in descriptors:
            off = r['slices'][0]
            wrong = descriptors[ASSET if h==PAIR else PAIR]
            bad = bytearray(raw)
            struct.pack_into('<i',bad,off,wrong-h-off-4)
            require(not compare(bad,im.body(h),mtr['relocations'])['relocation_qualified'], 'descriptor swap')
        if h in (PAIR,ASSET,0x1871460):
            off,wrong = {PAIR:(110,DESCRIPTION), ASSET:(366,COIN), 0x1871460:(171,0x264fdc0)}[h]
            bad = bytearray(raw)
            struct.pack_into('<i',bad,off,wrong-h-off-4)
            require(not compare(bad,im.body(h),mtr['relocations'])['relocation_qualified'], 'wrong destination')
        print(hex(h),hex(im.ends[h]),len(b),mtr['before']['raw_equal_bytes'],
              mtr['before']['equal_non_relocation_bytes'],mtr['after']['raw_equal_bytes'],
              len(fields),len(dest[h]),len(mtr['relocations']))
        result.append(mtr)
    require(len(set(tables.values()))==len(SITES), 'merged table')
    print('without masks',sum(not r['relocations'] for r in result))
    print('tables',{hex(h):hex(t) for h,t in tables.items()})
    print('distinct',len({r['prior_sha256'] for r in result}), 'total',
          sum(r['end']-r['start'] for r in result),
          sum(r['before']['raw_equal_bytes'] for r in result),
          sum(r['before']['equal_non_relocation_bytes'] for r in result),
          sum(r['after']['raw_equal_bytes'] for r in result),
          sum(len(r['resolved']) for r in result),sum(len(r['relocations']) for r in result))
    return dict(target_sha256=rust.SHA, records=result, tables=tables)


def normalized(data):
    copy = json.loads(encode(data))
    for a,r in copy['rows'].items():
        if int(a) in TEXT and len(r['fde'])==48:
            require(r['fde'].endswith('00000000'), 'padding')
            r['fde'] = '10000000'+r['fde'][8:40]
        r.pop('fde_offset')
        r.pop('cie_offset')
        r['fde'] = r['fde'][:8]+r['fde'][16:]
    return encode(copy)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--control',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'objects.json'
    if args.objects:
        fresh = extract(args.objects,False)
        replay = encode(run(json.loads(encode(fresh))))
        if args.write:
            path.write_bytes(encode(fresh))
    data = json.loads(path.read_bytes())
    result = encode(run(data))
    if args.control:
        control = extract(args.control,True)
        require(all(control[h]['code']==data['rows'][str(h)]['code'] and
                    control[h]['fields']==data['rows'][str(h)]['fields'] for h in PARENTS if h not in EXTRA), 'control drift')
        print('same caller bytes and masks',len(control)-len(EXTRA))
        for h in EXTRA:
            code = bytes.fromhex(control[h]['code'])
            other = bytes.fromhex(data['rows'][str(h)]['code'])
            print('negative',hex(h),len(code),len(other),digest(code))
            if len(code)==len(other):
                require(control[h]['fields']==data['rows'][str(h)]['fields'], 'mask drift')
                diffs = [i for i,(a,b) in enumerate(zip(code,other,strict=True)) if a!=b]
                print('fixed differences',diffs)
                require(len(diffs)==9 and not compare(code, rust.Image(rust.NODE.read_bytes()).body(h),
                        control[h]['fields'])['relocation_qualified'], 'negative matched')
    if args.objects:
        require(normalized(fresh)==normalized(data) and replay==result,'build drift')
    comparison = HERE/'comparison.json'
    if args.write and args.objects:
        comparison.write_bytes(result)
    require(comparison.read_bytes()==result, 'comparison drift')
    print(path.name,digest(path.read_bytes()),comparison.name,digest(result))
