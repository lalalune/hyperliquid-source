"""RE-005 #3912. Follow actual ELF symbol definitions from buffered vote readers."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
FAMILY = HERE.parent/'RE-002-node115-serde-family-b'
sys.path[:0] = [str(FAMILY), str(HERE.parent/'RE-005-action-question-1873b30')]
from census import demangle
from question import compare, digest, encode, frame, require, rust, uw
import unwind

RMP, JSON = 0x2097210, 0x2115190
ROOTS = {'rmp': (RMP, 0x20affa0), 'json': (JSON, 0x20f4fe0)}
# Direct field decoders, sequence accessors and selected error and cleanup paths.
SELECT = {
    0x200c600, 0x200cd60, 0x2129d10, 0x2121af0, 0x2121060, 0x200e0c0,
    0x200bdf0, 0x200d600, 0x1ff05c0, 0x200c380, 0x1feff60, 0x21284e0,
    0x200c020, 0x2009c20, 0x211eb80, 0x200df20, 0x200a9d0, 0x200cae0,
    0x1fefdf0, 0x200d2f0, 0x1ff0390, 0x25d57b0, 0x2122450,
    0x21de380, 0x21de5a0, 0x21de1e0, 0x21db4e0, 0x21df0a0, 0x21df140,
    0x21defe0, 0x21def40, 0x21dc080, 0x21dee30, 0x21d8eb0,
}


def extract(root, mode, im, *, cleanup=False, selection=SELECT, trace=False, units=16):
    """Resolve section-local references by section and offset, including aliases."""
    objects = {}
    definitions = {}
    global_defs = {}
    expected = {r['symbol']:r for r in json.loads((FAMILY/'census.json').read_bytes())['windows']
                if r['start'] in ROOTS[mode]}
    todo = []
    for path in sorted((root/mode/rust.TRIPLE/'release/deps').glob('family_b_bin-*.family_b-*.rcgu.o.rcgu.o')):
        obj = uw.Object(path.read_bytes())
        table = next(s for s in obj.sh if s[1]==2)
        objects[obj] = table[7]  # sh_info, first non-local symbol
        for names,i,o,n in obj.functions():
            definitions[obj,i,o] = names,n
            for name in names:
                if 'ContentDeserializer' in name and 'deserialize_struct' in name and (
                        '26NewPriorityRateDelayParams' in name or '22GasAuctionChangeParams' in name):
                    spec = expected.get(demangle(name))
                    if spec:
                        require(digest(obj.body(i,o,n)[0])==spec['body_sha256'],'parent digest')
                        todo.append((spec['start'],obj,i,o))
        for sym,(_,kind,i,o,n) in enumerate(obj.syms):
            if sym>=objects[obj] and kind==2 and n and (obj,i,o) in definitions:
                global_defs.setdefault(obj.symbol(sym),[]).append((obj,i,o))
    require(len(objects)==units and sorted(t[0] for t in todo)==sorted(ROOTS[mode]),'build roots')
    todo.sort(key=lambda item:item[0])
    if trace and mode=='rmp':
        variant, = [key for key,(names,n) in definitions.items() if n==132 and
                    any('unknown_variant' in name and demangle(name)==
                        '<rmp_serde::decode::Error as serde_core::de::Error>::unknown_variant'
                        for name in names)]
        todo.append((0x17fbba0,*variant))
    index = {entry:no for no,entry in enumerate(todo)}
    rows = []
    ids = {}
    for h,obj,i,o in todo:
        names,n = definitions[obj,i,o]
        code,mask = obj.body(i,o,n)
        rel = sorted((at-o,k,s,ad) for at,(k,s,ad) in obj.relocations(i).items() if o<=at<o+n)
        fields = [dict(offset=t,kind=k,width=4,addend=ad) for t,k,s,ad in rel]
        require(mask==tuple((f['offset'],4) for f in fields),'mask')
        row = dict(start=h,code=code.hex(),fields=fields,calls={},
                             symbols=sorted(demangle(name).split('.llvm.')[0] for name in names))
        if cleanup and h==0x21db4e0:
            row['imports'] = [obj.symbol(s) for t,k,s,ad in rel]
        if trace:
            row['definition'] = ids.setdefault((obj,i,o),len(ids))
            row['unit'] = list(objects).index(obj)
            row['section'] = i
            row['imports'] = {}
            for t,k,s,a in rel:
                if (k==9 or (k==4 and im.operand(h,t) not in selection) or
                        (k==2 and h in (0x17fbab0,0x17fbb40,0x17fbba0) and not obj.syms[s][2])):
                    name = obj.symbol(s)
                    require(name and a==-4,'import reference')
                    row['imports'][t] = demangle(name).split('.llvm.')[0] if name.startswith('_R') else name
            if h in (0x21d8eb0,0x230ce30):
                k,s,a = obj.relocations(i)[o+26]
                _,_,j,v,_ = obj.syms[s]
                require(k==2 and v+a+4==0 and len(obj.section(j))==84,'drop table')
                table = obj.relocations(j)
                require(sorted(table)==list(range(0,84,4)),'table extent')
                row['dispatch'] = []
                for at,(k,s,a) in sorted(table.items()):
                    _,_,j,v,_ = obj.syms[s]
                    require(k==2 and j==i,'branch section')
                    row['dispatch'].append(v+a-at-o)
            if h in (0x17fbab0,0x17fbb40,0x17fbba0):
                row['formats'] = {}
                for t,k,s,a in rel:
                    _,_,j,v,z = obj.syms[s]
                    if k==2 and j:
                        require(a==-4 and z>0,'format')
                        row['formats'][t] = obj.section(j)[v:v+z].hex()
        rows.append(row)
        print(mode,hex(h),n,digest(code),row['symbols'][0])
        if len(im.body(h))!=n:
            continue
        require(compare(code,im.body(h),fields)['relocation_qualified'],'body '+hex(h))
        fr = obj.frame(i,o)
        require(fr['range']==n,'source frame')
        sh,start,end,(cie,_),back = obj._sites[i,o]
        row.update(fde_offset=start,cie_offset=back,cie=cie.hex(),fde=obj.section(sh)[start:end].hex(),
                   personality=fr['personality'],lsda=fr['lsda'].hex() if fr['lsda'] else None)
        for t,k,s,ad in rel:
            if k!=4 or ad!=-4 or im.operand(h,t) not in selection:
                continue
            a = im.operand(h,t)
            require(code[t-1] in (0xe8,0xe9),'not direct')
            _,_,j,v,_ = obj.syms[s]
            if j:
                definition = obj,j,v
            else:
                require(s>=objects[obj],'undefined local')
                definition, = global_defs[obj.symbol(s)]
            entry = (a,*definition)
            if entry not in index:
                index[entry] = len(todo)
                todo.append(entry)
            row['calls'][t] = index[entry]
    return rows


def check_frame(node, row):
    h = row['start']
    if h!=0x21def40:
        return frame(node,row,h)
    t = node.fdes[h]
    slot = node.cies[t['cie']]['personality_slot']
    fde,cie = unwind.place(row,t,slot)
    target = node._record_bytes(t['fde'])
    require(cie==node._record_bytes(t['cie']) and row['lsda']==node.frame(h)['lsda'].hex()
            and fde[4:]==target[4:]+bytes(4) and fde[:4]==(len(target)).to_bytes(4,'little'),
            'unexpected MapDeserializer frame')
    return dict(**t,slot=slot,raw_fde=target.hex(),raw_cie=cie.hex(),extra_fde_bytes=4)


def check(rows, mode, control, im, node):
    results = []
    missed = []
    for row in rows:
        h = row['start']
        code = bytes.fromhex(row['code'])
        target = im.body(h)
        fields = row['fields']
        result = dict(start=h,end=im.ends[h],source_sha256=digest(code),target_sha256=digest(target),
                      source_length=len(code))
        results.append(result)
        if len(target)!=len(code):
            require(not row['calls'],'edges on mismatch')
            missed.append((h,len(code),len(target)))
            continue
        m = compare(code,target,fields)
        require(m['relocation_qualified'] and
                not compare(unwind.flip(code,0),target,fields)['relocation_qualified'],'fixed byte')
        result.update(metric=m,frame=check_frame(node,row))
        sites = {f['offset'] for f in fields if f['kind']==4 and f['addend']==-4
                 and im.operand(h,f['offset']) in SELECT}
        require(sites==set(map(int,row['calls'])),'edge census')
        for off,num in row['calls'].items():
            t = int(off)
            require(code[t-1] in (0xe8,0xe9) and im.operand(h,t)==rows[num]['start'],'edge')
    print(mode,'extent misses',[(hex(h),n,z) for h,n,z in missed])
    expected = {
        ('rmp',True):[(0x21db4e0,139,194),(0x2121af0,666,271),(0x2121060,295,271)],
        ('json',True):[(0x2009c20,481,257),(0x211eb80,400,344)],
        ('rmp',False):[(0x21db4e0,139,194),(0x200e0c0,295,296)],
        ('json',False):[],
    }
    require(sorted(missed)==sorted(expected[mode,control]),'unexpected mismatch')
    by = {r['start']:r for r in rows}
    root,gas = ROOTS[mode]
    require(set(by)>=set(ROOTS[mode]),'roots')

    def follow(h, *offsets):
        i, = {by[h]['calls'][str(o)] for o in offsets}
        return rows[i]
    if mode=='rmp':
        d,r = follow(root,849,2960),follow(root,1153,5484)
        require(d['code']==r['code'] and d['fields']==r['fields'] and
                follow(root,2011,7946) is follow(gas,1359,2159),'option sharing')
        if not control:
            outer = follow(d['start'],90,127)
            common = follow(r['start'],90,127)
            require(outer is not common and follow(outer['start'],47,93) is common,'merge')
            inner = follow(common['start'],47,93)
            require(inner['code']==outer['code']==common['code'] and
                    follow(inner['start'],47,93)['start']==0x200e0c0,'string chain')
            # Four independent rate-field calls in StartFeeTrialAction.
            for site in [0x211803d,0x21181f1,0x21180c1,0x2118157]:
                require(im.at(site,1)==b'\xe8' and im.operand(site,1)==common['start'],'fee peer')
            # A swapped 248-byte candidate passes the masked test but bypasses the outer adapter.
            require(compare(bytes.fromhex(r['code']),im.body(d['start']),r['fields'])['relocation_qualified']
                    and im.operand(d['start'],90)!=common['start'],'swap')
    else:
        d,r = follow(root,873,2644),follow(root,1170,4192)
        require(follow(root,1943) is follow(gas,1237,1982) is follow(0x21de380,95)
                and follow(root,1039) is follow(0x21de5a0,93) and d is follow(0x21de1e0,115),'seeds')
        if not control:
            common = follow(d['start'],127,203,253,287)
            require(common is follow(r['start'],85,129)
                    and follow(common['start'],84,138,186)['start']==0x200df20,'string chain')
    require('DurationString' in str(d['symbols']) and
            ('alloc::string::String' if control else 'FpDecimalString') in str(r['symbols']),'option role')
    if not control:
        require(len(common['symbols'])==2 and all(any(t in s for s in common['symbols'])
                for t in ('DurationString','FpDecimalString')),'alias')
    return results


def run(data,im,node,control):
    require(data['target_sha256']==rust.SHA,'digest')
    results = {}
    unique = {}
    for mode in ROOTS:
        rows = data[mode]
        results[mode] = check(rows,mode,control,im,node)
        for r in results[mode]:
            if 'metric' in r:
                prior = unique.setdefault(r['start'],r)
                require(prior['source_sha256']==r['source_sha256'],'copy disagreement')
        print(mode,'rows',len(rows),'selected calls',sum(len(r['calls']) for r in rows))
    total = sum(r['source_length'] for r in unique.values())
    metrics = [r['metric'] for r in unique.values()]
    raw = sum(m['raw_equal_bytes'] for m in metrics)
    fixed = sum(m['equal_non_relocation_bytes'] for m in metrics)
    print('unique qualified targets',len(unique),'object hashes',len({r['source_sha256'] for r in unique.values()}),
          'bytes',total,'raw',raw,'fixed',fixed,'masks',(total-fixed)//4)
    if not control:
        require(unique.keys()==(SELECT|set(sum(ROOTS.values(),())))-{0x200e0c0},'coverage')
    return results


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',type=Path)
    ap.add_argument('--control',action='store_true')
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    path = HERE/('control.json' if args.control else 'decimal.json')
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    if args.objects:
        data = dict(target_sha256=rust.SHA)
        for mode in ROOTS:
            data[mode] = extract(args.objects,mode,im)
        data = json.loads(encode(data))
    else:
        require(not args.write,'objects required')
        data = json.loads(path.read_bytes())['data']
    report = encode(dict(data=data,results=run(data,im,node,args.control)))
    if args.write:
        path.write_bytes(report)
    saved = json.loads(path.read_bytes())
    # Object section order can move a record. Check both back-pointers with
    # unwind.place before comparing the records at their linked coordinates.
    if report!=path.read_bytes() and args.objects:
        require(encode(run(saved['data'],im,node,args.control))==encode(saved['results']),'saved comparison')
        for mode in ROOTS:
            for x,y in zip(data[mode],saved['data'][mode],strict=True):
                if 'fde' in x:
                    if x['fde_offset']!=y['fde_offset']:
                        print(mode,hex(x['start']),'object FDE offsets',x['fde_offset'],y['fde_offset'])
                    for row in (x,y):
                        del row['fde_offset'],row['cie_offset']
                        row['fde'] = row['fde'][:8]+row['fde'][16:]
        require(encode(data)==encode(saved['data']) and
                json.loads(report)['results']==saved['results'],'object drift')
    else:
        require(report==path.read_bytes(),'evidence drift')
    print(path.name,"saved",digest(path.read_bytes()),"run",digest(report))
