"""RE-005 #3912. Predict the byte-sequence reader of nine priority parameters."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-005-action-question-1873b30'))
from question import ROWS, compare, digest, encode, frame, link, original, require, rust, scope, uw

PARAMS = 0x1842550
RESERVE = 0x186c130
PEERS = (RESERVE,0x1870740,0x180f630,0x186f980)
TEXT = b'struct NewPriorityRateDelayParams with 9 elements'
SEEDS = [(PARAMS,732,150),(PARAMS,794,143),(PARAMS,843,165),(RESERVE,1073,165)]


def extract(base,control=False):
    index = defaultdict(list)
    callers = {}
    for path in sorted((base/rust.TRIPLE/'release/deps').glob('direct-*.direct.*.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        for n,b,refs in rust.read_object(path)[0]:
            index[n].append((path,b,refs))
            if '9visit_seq' not in n or not refs or refs[0][1][0]!='strings':
                continue
            if 'NewPriorityRateDelayParams' in n and refs[0][1][1]==[TEXT.hex()]:
                if control:
                    require(len(b)==2367, 'control extent')
                    print('no defaults',digest(path.read_bytes()),n,len(b),digest(b))
                    return
                h = PARAMS
            else:
                hits = [a for a in PEERS if rust.short(n)==ROWS[a]['symbol']
                        and b==original(ROWS[a]) and [f for f,_ in refs]==ROWS[a]['relocations']
                        and refs[0][1][1]==ROWS[a]['refers'][0][1]]
                if not hits:
                    continue
                h, = hits
            require(h not in callers, 'duplicate')
            callers[h] = n
    require(not control and set(callers)=={PARAMS,*PEERS},'missing caller')
    groups = defaultdict(list)
    tables = set()
    objects = {}

    def section(n,key):
        (path,b,refs), = index[n]
        if path not in objects:
            obj = uw.Object(path.read_bytes())
            objects[path] = obj,scope(path),{s:(i,o,z) for names,i,o,z in obj.functions() for s in names}
            print('unit',digest(obj.data))
        obj,bindings,symbols = objects[path]
        i,o,z = symbols[n]
        fields = [f for f,_ in refs]
        require(obj.body(i,o,z)==(b,tuple((f['offset'],4) for f in fields)), 'extent')
        fr = obj.frame(i,o)
        require(fr['range']==len(b),'object frame')
        sh,begin,end,(cie,_),back = obj._sites[i,o]
        row = dict(code=b.hex(), fields=fields, fde_offset=begin, cie_offset=back, cie=cie.hex(),
                   fde=obj.section(sh)[begin:end].hex(),personality=fr['personality'],
                   lsda=fr['lsda'].hex() if fr['lsda'] else None)
        calls = {}
        for f,(k,v) in refs:
            at = f['offset']
            if k=='symbol':
                require(bindings[v] in ({0},{1}),'scope')
                groups[(path if bindings[v]=={0} else None,v,f['kind'])].append((key,at))
                if f['kind']==4 and bindings[v]=={1}:
                    calls[at] = v
            elif k=='strings' and isinstance(key,int):
                if key==PARAMS:
                    require(v==[TEXT.hex()],'wrong descriptor')
                    row.setdefault('slices',[]).append(at)
                kind,s,add = obj.relocations(i)[o+at+7]
                j,pos = obj.place((kind,s,add+4))
                require((kind,add,pos)==(2,-4,0) and obj.section(j)==struct.pack('<4Q',0,16,8,0),'table')
                (slot,(kind,s,add)), = obj.relocations(j).items()
                require((slot,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in obj.symbol(s),'method')
                tables.add((path,j))
        print(key,n,len(b),digest(b))
        return row,calls,bindings[n]

    parent, helpers, calls = None, [], {}
    for a,n in callers.items():
        row,calls[a],_ = section(n,a)
        if a==PARAMS:
            parent = row
    require(len(tables)==1 and calls[RESERVE][1073]==calls[RESERVE][1141],'sharing')
    for a,o,size in SEEDS:
        n = calls[a][o]
        row,edges,binding = section(n,str(o))
        require('17next_element_seed' in n and binding=={1} and len(row['code'])==size*2
                and len(edges)==1 and '8visit_u8' in next(iter(edges.values())), 'seed')
        helpers.append(row)
    # Keep only subject sites with evidence in at least one independent caller.
    witnesses = {}
    for group in groups.values():
        peers = sorted((a,t) for a,t in group if a in PEERS)
        for a,o in group:
            if a not in PEERS and peers:
                witnesses.setdefault(str(a),{})[o] = peers
    return dict(target_sha256=rust.SHA,parent=parent,helpers=helpers,witnesses=witnesses)


def run(data):
    require(data['target_sha256']==rust.SHA,'target')
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    for a in PEERS:
        r = ROWS[a]
        require(compare(original(r),im.body(a),r['relocations'])['relocation_qualified'] and
                all(rust.refers(im,a,f['offset'],v) is not False
                    for f,v in zip(r['relocations'],r['refers'],strict=True)), 'peer')
    def predict(key):
        dest = {}
        for k,sites in data['witnesses'][str(key)].items():
            require(all(h in PEERS for h,t in sites),'self')
            dest[int(k)], = {im.operand(h,t) for h,t in sites}
        return dest

    vt, = {im.operand(h,ROWS[h]['relocations'][0]['offset']+7) for h in PEERS}
    require(vt==0x641ce90 and im.at(vt,24)==struct.pack('<3Q',0,16,8)
            and im.pointers[vt+24]==0x5c4f180,'Expected')
    descriptor, = [s for s,t in im.pointers.items() if vt<s<vt+0x3000 and
                   im.at(s+8,8)==struct.pack('<Q',len(TEXT)) and im.at(t,len(TEXT))==TEXT]
    parent = data['parent']
    dest = predict(PARAMS)
    require(parent['slices']==[40,1164,1298],'three required positions')
    for o in parent['slices']:
        dest[o],dest[o+7] = descriptor,vt
    results = []
    for (a,o,n),row in zip(SEEDS,data['helpers'],strict=True):
        b,fields = bytes.fromhex(row['code']),row['fields']
        require(len(b)==n and len(fields)==3 and row['lsda'] is None,'helper')
        inner,location,panic = (f['offset'] for f in fields)
        d = predict(o)
        require(inner in d and panic in d,'insufficient peers')
        d[location], = {im.operand(h,t) for h,t in [(RESERVE,2018),(0x186f980,927)]}
        hits = {h:im.operand(h,inner) for h,e in im.ends.items() if 0x1400000<=h<0x2624460 and e-h==n
                and compare(b,im.body(h),fields)['relocation_qualified']}
        chosen, = [h for h,v in hits.items() if v==d[inner]]
        require(len(hits)=={150:7,143:3,165:4}[n],'candidate count')
        if a==PARAMS:
            require(dest.setdefault(o,chosen)==chosen,'peer vs inner')
        else:
            require({im.operand(a,t) for t in (1073,1141)}=={chosen},'Reserve')
        _,m = link(im,chosen,b,fields,d,kinds=(2,4,9))
        require(m['after']['raw_equal'],'helper placement')
        m.update(frame=frame(node,row,chosen), candidates=hits)
        results.append(m)
        print(hex(a),o,hex(chosen),hex(d[inner]),len(hits),m['before']['raw_equal_bytes'],n)
    code = bytes.fromhex(parent['code'])
    require(digest(code)=='7a01d942a00f1cd79d5c94975bf07ed9e95d016c894d5074df694d32f7b9b7d2','family B')
    _,metric = link(im,PARAMS,code,parent['fields'],dest,kinds=(2,4,9))
    metric['frame'] = frame(node,parent,PARAMS)
    print(hex(PARAMS),hex(im.ends[PARAMS]),metric['before']['raw_equal_bytes'],
          metric['before']['equal_non_relocation_bytes'],len(dest),metric['after']['raw_equal_bytes'])
    require(metric['after']['raw_equal'] and not metric['relocations'],'parent')
    return dict(target_sha256=rust.SHA, parent=metric, seeds=results)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--control',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'priority.json'
    if args.control:
        extract(args.control,True)
    if args.objects:
        data = json.loads(encode(extract(args.objects)))
        result = run(data)
        if args.write:
            path.write_bytes(encode(dict(data=data,comparison=result)))
    saved = json.loads(path.read_bytes())
    require(encode(run(saved['data']))==encode(saved['comparison']),'drift')
    if args.objects:
        require(encode(result)==encode(saved['comparison']) and
                encode(data['witnesses'])==encode(saved['data']['witnesses']),'build drift')
    print(path.name,digest(path.read_bytes()))
