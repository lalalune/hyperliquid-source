"""Compare the tuple error in five outcome readers and test their field calls."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT/'research/work-items'
sys.path.insert(0, str(PACKETS/'RE-005-action-question-1873b30'))
from question import ANCHORS, ROWS, compare, digest, encode, frame, link, original, require, rust, scope, uw

SETTLE, QUESTION, OUT, REGISTER = 0x183f9a0, 0x18400c0, 0x184dd60, 0x184e680
TEMPLATE = 0x18421e0
ANCHORS = {**ANCHORS, TEMPLATE:(118,'RegisterTemplateArgs',4)}
NEW = (SETTLE, OUT, REGISTER, TEMPLATE)
DECIMAL = {0x186f8b0:[74], 0x186f640:[218,297], 0x1870f80:[208,287],
           0x18279b0:[117,209,297,386], 0x184cda0:[381], 0x183d9b0:[283], SETTLE:[223]}
ROLES = [(0x25d52a0,{0x1874200:[84],0x1864d10:[112],0x184cda0:[115],TEMPLATE:[118]}),
         (0x25d5710, DECIMAL), (0x24a3c40, {0x1873cb0:[211],0x1873e10:[211],SETTLE:[295]}),
         (0x25d5480,{0x1873e10:[80],SETTLE:[88]}), (0x25d5180,{0x1873cb0:[80],QUESTION:[85]}),
         (0x25d53e0,{0x1871340:[82],OUT:[85],REGISTER:[85]})]
ALL = sorted({h for _,sites in ROLES for h in sites})
PAIR = {SETTLE:407,QUESTION:313,OUT:235,REGISTER:235,TEMPLATE:509}


def pair_evidence(paths, symbol):
    def definition(name):
        matches = []
        for path in paths:
            raw = path.read_bytes()
            if raw[:4]!=b'\x7fELF' or name.encode() not in raw:
                continue
            obj = uw.Object(raw)
            for i,(_,_,sh,o,n) in enumerate(obj.syms):
                if sh and n and obj.symbol(i)==name:
                    require(scope(path)[name]=={1},'private definition')
                    matches.append((path,obj,sh,o,n))
        match, = matches
        print('pair',name,digest(match[1].data))
        return match

    _,obj,j,o,n = definition(symbol)
    require((o,n)==(0,32),'pair table size')
    (off,(kind,s,add)), = obj.relocations(j).items()
    fmt = obj.symbol(s)
    require((off,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in fmt,'expected formatter')
    path,_,_,_,_ = definition(fmt)
    (code,refs), = [(b,r) for name,b,r in rust.read_object(path)[0] if name==fmt]
    (field,(kind,sym)), = refs
    require(kind=='symbol' and field==dict(offset=14,kind=2,width=4,addend=-4),'literal field')
    _,raw,i,pos,size = definition(sym)
    return dict(table=obj.section(j).hex(),code=code.hex(),field=field,
                literal=raw.section(i)[pos:pos+size].hex())


def negative(directory, image):
    seen = set()
    sizes = {SETTLE:1400, QUESTION:607, OUT:738, REGISTER:1129,TEMPLATE:1354}
    for path in sorted((directory/rust.TRIPLE/'release/deps').glob('direct-*.direct.*.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        for name,b,refs in rust.read_object(path)[0]:
            if '9visit_seq' not in name or not refs:
                continue
            for h,(_,label,n) in ANCHORS.items():
                expected = [f'struct {label} with {n} elements'.encode().hex()]
                if label in name and refs[0][1][0]=='strings' and refs[0][1][1]==expected:
                    require(h not in seen and len(b)==sizes[h]!=len(image.body(h)), 'control size')
                    seen.add(h)
                    calls = [f['offset'] for f,(k,v) in refs if k=='symbol' and '8visit_u8' in v]
                    print('control',hex(h),len(b),len(image.body(h)),digest(b),'visit_u8',calls)
                    if h==SETTLE:
                        require(calls==[431], 'outlined call')
    require(seen==set(ANCHORS),'missing control')


def extract(directory, image):
    # Use only the direct binary's own post-LTO object, not an imported duplicate.
    found, tables = {}, set()
    for path in sorted((directory/rust.TRIPLE/'release/deps').glob('direct-*.direct.*.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        obj = uw.Object(path.read_bytes())
        symbols = {s:(i,o,n) for names,i,o,n in obj.functions() for s in names}
        bindings = scope(path)
        for name,b,refs in rust.read_object(path)[0]:
            if '9visit_seq' not in name or not refs or refs[0][1][0]!='strings':
                continue
            for h in ALL:
                if h in ANCHORS:
                    _,label,n = ANCHORS[h]
                    if label not in name or refs[0][1][1]!=[f'struct {label} with {n} elements'.encode().hex()]:
                        continue
                elif rust.short(name)!=ROWS[h]['symbol'] or b!=original(ROWS[h]) or refs[0][1][1]!=ROWS[h]['refers'][0][1]:
                    continue
                require(h not in found,'ambiguous section')
                i,o,size = symbols[name]
                fields = [f for f,_ in refs]
                require(obj.body(i,o,size)==(b,tuple((f['offset'],4) for f in fields)), 'section')
                calls = {}
                for f,(kind,v) in refs:
                    if kind=='symbol' and '11deserialize' in v and f['kind']==4:
                        require(bindings[v]=={1},'local symbol')
                        calls[f['offset']] = v
                # Do not retain path-dependent anonymous LLVM suffixes as symbol identities.
                refs = [(f,('data',None) if k=='symbol' and '.llvm.' in str(v) else (k,v))
                        for f,(k,v) in refs]
                record = dict(calls=calls)
                if h in ANCHORS:
                    kind,idx,add = obj.relocations(i)[o+PAIR[h]]
                    require((kind,add)==(2,-4) and bindings[obj.symbol(idx)]=={1},'tuple object')
                    tables.add(obj.symbol(idx))
                    fr = obj.frame(i,o)
                    require(fr['range']==size,'object extent')
                    sh,start,end,(cie,_),back = obj._sites[i,o]
                    record.update(fde_offset=start,cie_offset=back,cie=cie.hex(),fde=obj.section(sh)[start:end].hex(),
                                  personality=fr['personality'],lsda=fr['lsda'].hex() if fr['lsda'] else None)
                found[h] = (name,b,refs),record
                print(hex(h),digest(obj.data),name,len(b))
    require(sorted(found)==ALL,'missing visitors '+str([hex(h) for h in ALL if h not in found]))
    for dest,sites in ROLES:
        symbol, = {found[h][1]['calls'][o] for h,offsets in sites.items() for o in offsets}
        print('shared',hex(dest),symbol)
    classes = {k:dict(rec['calls']) for k,(_,rec) in found.items()}
    rows = {}
    for h in ALL:
        _,r = found[h]
        # Store the call equivalence classes without the workspace-specific crate hash.
        r['calls'] = {o:[rust.short(v),min((k,t) for k,group in classes.items()
                            for t,u in group.items() if v==u)] for o,v in r['calls'].items()}
        rows[h] = r
    records,data = rust.records(image,{h:(found[h][0],'literals') for h in ALL},b'')
    table, = tables
    pair = pair_evidence(sorted((directory/rust.TRIPLE/'release/deps').glob('*.o')),table)
    return dict(target_sha256=rust.SHA,rows=rows,records=records,pair=pair),data


def verify(image, inputs, data):
    require(inputs['target_sha256']==rust.SHA,'digest')
    rows = {int(k):v for k,v in inputs['rows'].items()}
    records = {r['start']:r for r in inputs['records']}
    require(sorted(records)==sorted(rows)==ALL, 'record count')
    print('all',rust.measure(image,list(records.values()),data))
    node = uw.Image(image.data,uw.TARGET_NAMES)
    dest = {h:{} for h in ALL}
    seen = set()
    for a,sites in ROLES:
        name, = {tuple([rows[h]['calls'][str(o)][0],*rows[h]['calls'][str(o)][1]])
                 for h,offsets in sites.items() for o in offsets}
        require(name not in seen,'collapsed roles')
        seen.add(name)
        actual = {image.operand(h,o) for h,offsets in sites.items() if h not in ANCHORS for o in offsets}
        require(actual=={a},'peer disagreement')
        for h,offsets in sites.items():
            r = records[h]
            for o in offsets:
                require(any(f['offset']==o and f['kind']==4 and v==['symbol',name[0]]
                            for f,v in zip(r['relocations'],r['refers'],strict=True)), 'wrong field')
                dest[h][o] = a
    require(image.operand(0x25d52a0,35)==0x6432430 and image.pointers[0x6432430+24]==0x25eb470,
            'template ID formatter')
    table = image.operand(QUESTION,PAIR[QUESTION])
    method = image.pointers[table+24]
    text = b'tuple struct UnvalidatedOutcomeNameAndDescription'
    require(table==0x642c6d8 and method==0x22f5a80 and len(image.body(method))==25
            and image.body(method)[19]==len(text) and image.at(image.operand(method,14),len(text))==text,'pair')
    pair = inputs['pair']
    require(bytes.fromhex(pair['literal'])==text and image.at(table,32).hex()==pair['table'] and
            not any(table<=slot<table+32 and slot!=table+24 for slot in image.pointers),'vtable')
    code = bytes.fromhex(pair['code'])
    require(compare(code,image.body(method),[pair['field']])['relocation_qualified'],'fmt')
    print('formatter',hex(method),digest(code),digest(image.body(method)))
    result = []
    for h,r in records.items():
        off = r['source_offset']
        b = data[off:off+r['end']-h]
        if h in PAIR and h!=QUESTION:
            dest[h][PAIR[h]] = table
        _,metric = link(image,h,b,r['relocations'],dest[h],kinds=(2,4))
        if h in ANCHORS:
            metric['frame'] = frame(node,rows[h],h)
            print(hex(h),hex(image.ends[h]),digest(b),metric['before'],metric['after']['raw_equal_bytes'])
        else:
            require(original(ROWS[h])==b and r['relocations']==ROWS[h]['relocations'],'peer drift')
        result.append(metric)
    require(records[OUT]['source_offset']==records[REGISTER]['source_offset'] and
            not rust.refers(image,OUT,41,records[REGISTER]['refers'][0]),'descriptor swap')
    new = [records[h] for h in NEW]
    require(not rust.reused(new),'reused symbol')
    print('new',rust.measure(image,new,data))
    return dict(rust.pack(new),diagnostics=result)


def register(image,document):
    spec = importlib.util.spec_from_file_location('layouts',PACKETS/'RE-005-i3912-decoders-unit-layouts/rebuild.py')
    layouts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(layouts)
    require(HERE.parent==PACKETS,'packet must be installed')
    layouts.REL = HERE.relative_to(ROOT).as_posix()
    layouts.BODIES = layouts.REL+'/bodies.bin'
    layouts.RECORDS = layouts.REL+'/comparison.json'
    layouts.PREFIX = 'node115-re005-i3912-outcome-seq-'
    print('registered',layouts.register(image,rust.unpack(document)))


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--control',type=Path)
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--register',action='store_true')
    args = parser.parse_args()
    image = rust.Image(rust.NODE.read_bytes())
    def check(path,raw):
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes()==raw,'drift '+path.name)
        print(path.name,digest(raw))
    objects,bodies = HERE/'objects.json', HERE/'bodies.bin'
    if args.control:
        negative(args.control,image)
    if args.objects:
        inputs,b = extract(args.objects,image)
        check(objects,encode(inputs))
        check(bodies,b)
    result = verify(image,json.loads(objects.read_bytes()),bodies.read_bytes())
    check(HERE/'comparison.json',encode(result))
    if args.register:
        register(image,result)
