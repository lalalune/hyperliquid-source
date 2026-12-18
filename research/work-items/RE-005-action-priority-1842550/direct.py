"""Cross-check the direct JSON and MessagePack arms and bind the byte visitor."""
import argparse
import json
from pathlib import Path
from priority import HERE, PARAMS, TEXT, digest, encode, frame, link, require, rust, scope, uw

RMP, JSON = 0x1981140, 0x1e82f80
SPEC = {RMP:('9any_inner',9802,9750,'aba81603e8da8d4b1319cb2d2ea8070df34dc41d5bdb849f1e37e69f4b954afe'),
        JSON:('18deserialize_struct',6457,6513,'5bad5ac031dbadc9396e64ce322f6e9105cd7898e234e9ce44192a10fa138991')}


def extract(base,control):
    result = {}
    for path in sorted((base/rust.TRIPLE/'release/deps').glob('direct-*.direct.*.o')):
        if path.read_bytes()[:4]!=b'\x7fELF':
            continue
        for name,code,refs in rust.read_object(path)[0]:
            slices = [f['offset'] for f,(k,v) in refs if k=='strings' and v==[TEXT.hex()]]
            if not slices:
                continue
            if '9visit_seq' in name and 'NewPriorityRateDelayParams' in name and not control:
                require(digest(code)=='7a01d942a00f1cd79d5c94975bf07ed9e95d016c894d5074df694d32f7b9b7d2'
                        and scope(path)[name]=={0}, 'visitor')
                visitor = path,name
            for h,(stem,size,old,sha) in SPEC.items():
                if stem not in name:
                    continue
                require(h not in result and len(code)==(old if control else size),'size')
                print(hex(h),digest(path.read_bytes()),name,len(code),len(slices),digest(code))
                if control:
                    result[h] = len(code)
                    continue
                obj = uw.Object(path.read_bytes())
                (i,o,n), = [(i,o,n) for names,i,o,n in obj.functions() if name in names]
                fields = [f for f,_ in refs]
                require(digest(code)==sha and obj.body(i,o,n)==(code,tuple((f['offset'],4) for f in fields)),
                        'family B section')
                if h==RMP:
                    call, = [v for f,(k,v) in refs if k=='symbol' and f['offset']==3815 and f['kind']==4]
                    require(scope(path)[call]=={0},'call scope')
                    call = path,call
                fr = obj.frame(i,o)
                require(fr['range']==n,'range')
                sh,pos,end,(cie,_),back = obj._sites[i,o]
                result[h] = dict(fields=fields,slices=slices,code=code.hex(),fde_offset=pos,
                                 cie_offset=back,cie=cie.hex(),fde=obj.section(sh)[pos:end].hex(),
                                 personality=fr['personality'],lsda=fr['lsda'].hex() if fr['lsda'] else None)
    require(result.keys()==SPEC.keys(),'missing reader')
    if not control:
        require(call==visitor, 'visitor symbol')
        print('shared',call[1])
    return result


def run(rows):
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    data = json.loads((HERE/'priority.json').read_bytes())
    parent = data['comparison']['parent']
    require(parent['target_body_sha256']==digest(im.body(PARAMS)) and parent['after']['raw_equal'],
            'parent identification')
    s, = {parent['resolved'][str(o)] for o in data['data']['parent']['slices']}
    records = []
    for h,(_,n,_,sha) in SPEC.items():
        row = rows[str(h)]
        code = bytes.fromhex(row['code'])
        require(digest(code)==sha and im.ends[h]-h==n and len(row['slices'])==3,'section')
        for o in row['slices']:
            require(rust.refers(im,h,o,['strings',[TEXT.hex()]]),'descriptor')
        dest = {3815:PARAMS} if h==RMP else {}
        if h==RMP:
            dest.update({o:s for o in row['slices']})
        _,r = link(im,h,code,row['fields'],dest,kinds=(2,4))
        r['frame'] = frame(node,row,h)
        print(hex(h),hex(im.ends[h]),n,len(row['fields']),r['before']['raw_equal_bytes'],
              r['before']['equal_non_relocation_bytes'],r['after']['raw_equal_bytes'])
        records.append(r)
    return dict(target_sha256=rust.SHA,records=records)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--control',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'direct.json'
    if args.control:
        extract(args.control,True)
    if args.objects:
        rows = json.loads(encode(extract(args.objects,False)))
        fresh = run(rows)
        if args.write:
            path.write_bytes(encode(dict(rows=rows,comparison=fresh)))
    saved = json.loads(path.read_bytes())
    require(encode(run(saved['rows']))==encode(saved['comparison']),'drift')
    if args.objects:
        require(encode(fresh)==encode(saved['comparison']),'build drift')
    print(path.name,digest(path.read_bytes()))
