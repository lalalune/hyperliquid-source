"""Follow both serde_json enum paths. Bind a caller only after checking its fields."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-005-action-vote-cleanup-18952d0'))
from cleanup import ROWS, compare, digest, encode, frame, link, original, require, rust, scope, uw

GROUPS = {
    0x2416260: ('Abstraction', 'd default dexAbstraction e disabled i z u unifiedAccount p portfolioMargin'),
    0x241c5b0: ('GovCategory', 'accelerated constitutional ecosystem electoral'),
    0x241ddb0: ('GovChoice', 'yes no abstain'),
    0x25d7ab0: ('HintKind', 'dateTime date string shortString hlPerp uInt uDecimal'),
}
PEERS = HERE.parent/'RE-005-action-decoder-peers-2416260'
CLEAN = HERE.parent/'RE-002-node115-json-error-cleanups-link'


def extract(directory):
    index, shared = defaultdict(list), defaultdict(list)
    objects = {}
    for p in sorted((directory/rust.TRIPLE/'release/deps').glob('*.o')):
        if p.read_bytes()[:4]!=b'\x7fELF':
            continue
        funcs, data = rust.read_object(p)
        for name,get in data.items():
            shared[name].append(get)
        if p.name.startswith('direct-'):
            for name,b,fields in funcs:
                index[name].append((p,b,fields))

    def unit(p):
        if p not in objects:
            obj = uw.Object(p.read_bytes())
            funcs = {s:(i,o,n) for names,i,o,n in obj.functions() for s in names}
            objects[p] = obj, funcs, scope(p)
        return objects[p]

    def definition(name, source=None):
        (path,b,fields), = index[name]
        obj, funcs, bindings = unit(path)
        if source:
            require(bindings[name]==unit(source)[2][name]=={1}, 'non-global edge')
        i,o,n = funcs[name]
        masks = [f for f,_ in fields]
        require(obj.body(i,o,n)==(b,tuple((f['offset'],4) for f in masks)), 'code')
        fr = obj.frame(i,o)
        require(fr['range']==len(b), 'object FDE')
        sh,start,end,(cie,_),back = obj._sites[i,o]
        print('object',digest(obj.data),name)
        row = dict(code=b.hex(), fields=masks, fde_offset=start, cie_offset=back,
                   fde=obj.section(sh)[start:end].hex(), cie=cie.hex(), personality=fr['personality'],
                   lsda=fr['lsda'].hex() if fr['lsda'] else None)
        return row,path,{f['offset']:ref for f,ref in fields}

    out = {}
    for a,(ty,words) in GROUPS.items():
        name, = [s for s,defs in index.items() if '..'+ty+'$GT$11deserialize' in s and
                 any('.direct.' in p.name and b==original(ROWS[a]) for p,b,_ in defs)]
        parent,p,refs = definition(name)
        require(parent['fields']==ROWS[a]['relocations'],'parent relocation drift')
        group = {'parent':parent}
        seeds = []
        obj, funcs, _ = unit(p)
        i,o,_ = funcs[name]
        sites = []
        for off,(k,v) in refs.items():
            if k=='data':
                kind,sym,add = obj.relocations(i)[o+off]
                sh,pos = obj.place((kind,sym,add+4))
                raw = obj.section(sh)
                _,n,line,col = struct.unpack_from('<QQII',raw,pos)
                typ,sym,delta = obj.relocations(sh)[pos]
                _,_,sec,base,_ = obj.syms[sym]
                source = obj.section(sec)[base+delta:base+delta+n]
                require(typ==1 and source.endswith((b'/read.rs',b'/de.rs')), 'source location')
                sites.append([off,source.split(b'/')[-1].decode(),line,col])
            if k=='symbol' and 'drop_in_place$LT$serde_json..error..Error$GT$' in v:
                (local,drop,_), = [r for r in index[v] if r[0]==p]
                require(unit(local)[2][v]=={0},'drop binding')
                group['drop'] = [off,len(drop),digest(drop)]
        group['locations'] = sites
        for off,visit in ((128,202),(219,176)):
            kind,s = refs[off]
            require(kind=='symbol' and 'EnumAccess$GT$12variant_seed' in s, 'seed')
            row,path,fields = definition(s,p)
            group[str(off)] = row
            if ty=='GovChoice':
                pos = 251 if off==128 else 227
                k,sym = fields[pos]
                get, = shared[sym]
                k2,tags = get(-4)
                require(k=='symbol' and k2=='strings','inline names')
                row['strings'] = [pos,tags]
            else:
                k,sym = fields[visit]
                require(k=='symbol' and '..'+ty+'$GT$' in sym and 'visit_str' in sym and
                        unit(path)[2][sym]=={1}, 'field visitor')
                seeds.append((sym,path))
        if seeds:
            require(seeds[0][0]==seeds[1][0], 'two different visitors')
            row,_,fields = definition(*seeds[0])
            row['strings'], = [[o,v] for o,(k,v) in fields.items() if k=='strings']
            row['tables'] = [[o,v] for o,(k,v) in fields.items() if k=='table']
            group['visitor'] = row
        out[str(a)] = group
    return dict(target_sha256=rust.SHA,groups=out)


def run(inputs, read_line=597):
    require(inputs['target_sha256']==rust.SHA,'digest')
    image = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(image.data,uw.TARGET_NAMES)
    prior = json.loads((PEERS/'comparison.json').read_bytes())
    placed = (PEERS/'placed.bin').read_bytes()
    drops = json.loads((CLEAN/'linked-comparison.json').read_bytes())
    require(prior['target_sha256']==drops['target_sha256']==rust.SHA,'inputs')
    body = lambda r: bytes.fromhex(r['code'])

    def scan(r):
        return sorted(h for h,e in image.ends.items() if 0x1400000<=h<0x2624460 and e-h==len(body(r))
                      and compare(body(r),image.body(h),r['fields'])['relocation_qualified'])

    def strings(r,h):
        off,names = r['strings']
        p = image.operand(h,off)
        for i,s in enumerate(names):
            q = p+16*i
            if q not in image.pointers:
                return False
            n = int.from_bytes(image.at(q+8,8),'little')
            if n!=len(s)//2 or image.at(image.pointers[q],n).hex()!=s:
                return False
        return True

    records = []
    def controls(r,h):
        off,names = r['strings']
        bad = dict(r,strings=[off,[*names[1:],names[0]]])
        require(not strings(bad,h),'permuted tags')
        wrong = bytearray(body(r))
        fixed = set(range(len(wrong))) - {f['offset']+i for f in r['fields'] for i in range(f['width'])}
        wrong[max(fixed)] ^= 1
        require(not compare(wrong,image.body(h),r['fields'])['relocation_qualified'],'last fixed byte')

    def check(r,h):
        m = compare(body(r),image.body(h),r['fields'])
        require(m['relocation_qualified'],'body')
        records.append(dict(start=h,end=image.ends[h],source=digest(body(r)),target=digest(image.body(h)),
                            metrics=m,frame=frame(node,r,h)))

    sample = next(r for r in drops['records'] if r['start']==0x2437610)
    start = sample['source_offset']
    code = (CLEAN/'source-code.bin').read_bytes()[start:start+103]
    require(digest(code)==sample['source_sha256'],'drop input')
    masks = [dict(offset=o,width=4,kind=k,addend=add) for o,k,add,_ in sample['fields']]
    candidates = scan(dict(code=code.hex(),fields=masks))
    predictions = {}
    for a,(ty,words) in GROUPS.items():
        g = inputs['groups'][str(a)]
        check(g['parent'],a)
        require(body(g['parent'])==original(ROWS[a]), 'changed parent')
        info = {}
        visitor = None
        if 'visitor' in g:
            v = g['visitor']
            hits = scan(v)
            visitor, = [h for h in hits if strings(v,h)]
            check(v,visitor)
            controls(v,visitor)
            for off,table in v['tables']:
                base = image.operand(visitor,off)
                require(all(image.operand(base,4*j)-4*j-4==visitor+relative
                            for j,relative in enumerate(table)), 'jump table')
            info['visitor'] = [hits,visitor,image.operand(visitor,v['strings'][0])]
        dest = {}
        if ty=='Abstraction':
            base = image.operand(visitor,51)
            for ch in 'defipuz':
                q = base+4*(ord(ch)-ord('d'))
                jump = base+struct.unpack('<i',image.at(q,4))[0]
                if ch=='f':
                    require(jump==visitor+239,'invalid tag')
                else:
                    require(image.at(jump,4)==bytes([198,64,1,{'d':0,'e':0,'i':1,'z':2,'u':3,'p':4}[ch]]),
                            'short tag ordinal')
                print(ch,hex(jump))
        for off,vo in ((128,202),(219,176)):
            row = g[str(off)]
            names = (v if visitor else row)['strings'][1]
            require([bytes.fromhex(t).decode() for t in names]==words.split(),'ordered identifiers')
            hits = scan(row)
            if visitor:
                selected, = [h for h in hits if image.operand(h,vo)==visitor]
            else:
                selected, = [h for h in hits if strings(row,h)]
                controls(row,selected)
            check(row,selected)
            dest[off] = selected
            info[str(off)] = [hits,selected]
        drop,size,_ = g['drop']
        nearby = sorted(candidates,key=lambda h:abs(h-a))
        chosen = nearby[0]
        require(abs(chosen-a)<abs(nearby[1]-a) and size!=103,'drop control')
        evidence, = [r for r in drops['records'] if r['start']==chosen]
        require(digest(image.body(chosen))==evidence['sha256'] and image.ends[chosen]-chosen==103,
                'drop comparison')
        dest[drop] = chosen
        info['drops'] = nearby
        sites = []
        for o,file,line,col in g['locations']:
            p = image.operand(a,o)
            n,l,c = struct.unpack('<QII',image.at(p+8,16))
            require(image.at(image.pointers[p],n).endswith(('/'+file).encode()) and c==col,'location')
            require((line,l)==((read_line,570) if file=='read.rs' else (1882,1882)), 'line control')
            sites.append([o,p,l,c])
        info['locations'] = sites
        old, = [r for r in prior['records'] if r['start']==a]
        pos = old['source_offset']
        b = placed[pos:pos+old['end']-a]
        require(digest(b)==old['source_body_sha256'],'peer input')
        new,metric = link(image,a,b,old['relocations'],dest)
        info['diagnostic'] = metric
        for off in (128,219,drop):
            wrong = bytearray(new)
            other = nearby[1] if off==drop else dest[347-off]
            struct.pack_into('<i',wrong,off,other-a-off-4)
            require(not compare(wrong,image.body(a),metric['relocations'])['relocation_qualified'],'swapped')
        print(hex(a),ty,[(o,hex(h)) for o,h in dest.items()],'field',hex(visitor or 0),
              'direct drop size',size,'peer bytes',metric['before']['raw_equal_bytes'],
              'now',metric['after']['raw_equal_bytes'],'open',[f['offset'] for f in metric['relocations']])
        predictions[a] = info
    require(len(records)==len({r['start'] for r in records})==15,'duplicate')
    sums = {k:sum(r['metrics'][k] for r in records) for k in
            ('bytes','raw_equal_bytes','equal_non_relocation_bytes','raw_equal','relocation_qualified')}
    print(sums)
    return dict(target_sha256=rust.SHA,records=records,predictions=predictions,summary=sums)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--older',action='store_true',help='replay the serde_json 1.0.152 control')
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/('older.json' if args.older else 'objects.json')
    line = 570 if args.older else 597
    if args.objects:
        data = extract(args.objects)
        if args.write:
            path.write_bytes(encode(data))
        fresh = run(data,line)
    print(rust.SHA,digest(path.read_bytes()))
    retained = json.loads(path.read_bytes())
    results = run(retained,line)
    if args.older:
        base = json.loads((HERE/'objects.json').read_bytes())
        for key,group in retained['groups'].items():
            versions = base['groups'][key]
            for name,r in group.items():
                if isinstance(r,dict):
                    require(all(r[k]==versions[name][k] for k in ('fields','code')), 'version code drift')
            print('1.0.152',hex(int(key)),group['locations'])
    if args.objects:
        require(encode(fresh)==encode(results),'different placed result')
        for group in data['groups'].values():
            for row in group.values():
                if isinstance(row,dict):
                    print('frame',row['fde_offset'],row['cie_offset'],row['fde'])
        for obj in (retained,data):
            for group in obj['groups'].values():
                for row in group.values():
                    if isinstance(row,dict):
                        for k in ('fde_offset','cie_offset'):
                            del row[k]
                        row['fde'] = row['fde'][:8]+row['fde'][16:]
        require(data==retained,'different objects')
    path = HERE/'comparison.json'
    if args.write:
        path.write_bytes(encode(results))
    require(encode(results)==path.read_bytes(),'replay drift')
    print(path.name,digest(path.read_bytes()))
