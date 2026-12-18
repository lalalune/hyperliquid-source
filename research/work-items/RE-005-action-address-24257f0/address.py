"""RE-005 #3912. Disambiguate 114-byte visitor bodies through Expected::fmt."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-005-action-vote-cleanup-18952d0'))
from cleanup import ROWS, compare, digest, encode, frame, link, original, require, rust, scope, uw

SEEDS = HERE.parent/'RE-005-action-sequence-seeds-180f630'
PARENT = 0x180f630
READER = ROWS[0x24257f0]
VT = struct.pack('<4Q',0,0,1,0)


def extract(directory):
    paths = sorted((directory/rust.TRIPLE/'release/deps').glob('direct-*.o'))
    index = defaultdict(list)
    for path in paths:
        if path.read_bytes()[:4] == b'\x7fELF':
            funcs, _ = rust.read_object(path)
            for name,code,fields in funcs:
                index[name].append((path,code,fields))
    seeds = json.loads((SEEDS/'objects.json').read_bytes())
    groups = []
    for build in seeds['builds']:
        if build['units'] != 24:
            continue
        caller = build['callers'][str(PARENT)]
        (unit,body,fields), = index[caller['name']]
        require(unit.name == caller['unit'] and body == original(ROWS[PARENT]), 'caller')
        name, = [s for f,(k,s) in fields if f['offset']==134 and k=='symbol' and f['kind']==4]
        (path,code,fields), = index[name]
        require(scope(unit)[name] == scope(path)[name] == {1} and code == original(READER)
                and rust.short(name)==READER['symbol'] and [f for f,_ in fields]==READER['relocations'],
                'reader definition')
        obj = uw.Object(path.read_bytes())
        funcs = {s:(i,o,n) for names,i,o,n in obj.functions() for s in names}
        i,o,n = funcs[name]
        kind,sym,add = obj.relocations(i)[o+35]
        j,pos = obj.place((kind,sym,add+4))
        require((kind,add,pos)==(2,-4,0) and obj.section(j)==VT, 'vtable')
        (off,(kind,sym,add)), = obj.relocations(j).items()
        fmt = obj.symbol(sym)
        require((off,kind,add)==(24,1,0) and 'Expected$GT$3fmt' in fmt, 'method')
        (method,fs), = [(b,r) for p,b,r in index[fmt] if p==path]
        (f,(k,v)), = fs
        require(k=='symbol','expected external literal')
        definitions=[]
        for other in sorted(path.parent.glob('*.o')):
            blob=other.read_bytes()
            if blob[:4]!=b'\x7fELF' or v.encode() not in blob:
                continue
            _,shared=rust.read_object(other)
            if v in shared:
                require(scope(other)[v]=={1},'literal scope')
                definitions.append((other.name,digest(blob),v,shared[v](f['addend'])))
        (source,sha,symbol,(k,v)),=definitions
        require(k=='bytes' and bytes.fromhex(v)==b'tuple struct Address' and
                f==dict(offset=14,width=4,kind=2,addend=-4),'literal')
        frames = []
        for s in [name,fmt]:
            i,o,n=funcs[s]
            fr=obj.frame(i,o)
            require(fr['range']==n and fr['lsda'] is None,'frame')
            sh,start,end,(cie,_),back=obj._sites[i,o]
            frames.append(dict(fde_offset=start,cie_offset=back,fde=obj.section(sh)[start:end].hex(),
                               cie=cie.hex(),personality=fr['personality'],lsda=None))
        groups.append(dict(caller=caller['name'],reader=name,unit=path.name,sha256=digest(obj.data),
                           literal_unit=source,literal_sha256=sha,literal_symbol=symbol,
                           vtable=VT.hex(),method=fmt,body=method.hex(),literal=v,fields=[f],frames=frames))
    return dict(target_sha256=rust.SHA,groups=groups)


def run(inputs):
    require(inputs['target_sha256']==rust.SHA and len(inputs['groups'])==2,'build')
    image = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(image.data,uw.TARGET_NAMES)
    first,second = inputs['groups']
    require(first['reader']!=second['reader'] and all(first[k]==second[k] for k in
            ('body','fields','literal','vtable')),'alternative')
    code = original(READER)
    method = bytes.fromhex(first['body'])
    text = bytes.fromhex(first['literal'])
    require(len(code)==114 and len(method)==25 and method[19:23]==struct.pack('<I',len(text)), 'sizes')
    candidates, hits = [],[]
    for a,end in sorted(image.ends.items()):
        if not (0x1400000 <= a < 0x2624460 and end-a==len(code)):
            continue
        metric=compare(code,image.body(a),READER['relocations'])
        if not metric['relocation_qualified']:
            continue
        v=image.operand(a,35)
        m=image.pointers.get(v+24)
        row=dict(start=a,table=v,method=m)
        candidates.append(row)
        if not m or not 0x1400000 <= m < 0x2624460 or image.ends.get(m)!=m+25:
            continue
        if image.at(v,32)!=VT or any(v+k in image.pointers for k in (0,8,16)):
            continue
        raw=image.body(m)
        if raw[:14]!=method[:14] or raw[18:19]!=method[18:19] or raw[23:]!=method[23:]:
            continue
        n,=struct.unpack_from('<I',raw,19)
        if n>256:
            continue
        p=image.operand(m,14)
        row.update(pointer=p,literal=image.at(p,n).hex())
        if row['literal']==text.hex() and compare(method,raw,first['fields'])['relocation_qualified']:
            hits.append((a,v,m,p))
    (a,v,m,p),=hits
    require(len(candidates)==85,'search drift')
    controls={r['start']:bytes.fromhex(r['literal']) for r in candidates if r['start'] in (0x241e100,0x24a5980)}
    require(controls=={0x241e100:b'tuple struct CValidator',0x24a5980:b'tuple struct User'},'negative')
    print('fixed',len(candidates),'decoded',sum('literal' in r for r in candidates),'unique',
          *(hex(x) for x in hits[0]),text)
    for h,t in controls.items():
        print('control',hex(h),t)
    frames=[[frame(node,r,h) for r,h in zip(group['frames'],(a,m),strict=True)]
            for group in inputs['groups']]
    # Use all direct executable occurrences in the earlier peer search.
    peers=HERE.parent/'RE-005-action-decoder-peers-2416260'
    groups=json.loads((peers/'objects.json').read_bytes())['groups']
    sites=[]
    for item in inputs['groups']:
        group,=[sites for keys,sites in groups if [24,'direct','',4,item['reader']] in keys]
        sites.append(group)
    require(sites[0]==sites[1] and [PARENT,134] in sites[0],'caller alternatives')
    observations=[[h,o,image.operand(h,o)] for h,o in sites[0]]
    require({d for _,_,d in observations}=={a,*controls},'other targets')
    print('peer destinations',[(hex(h),o,hex(d)) for h,o,d in observations])
    _,formatter=link(image,m,method,first['fields'],{14:p},kinds=(2,))
    _,reader=link(image,a,code,READER['relocations'],{35:v},kinds=(2,))
    prior=json.loads((SEEDS/'comparison.json').read_bytes())
    body=bytes.fromhex(prior['placed_hex'])
    require(digest(body)==prior['parent']['source_body_sha256'],'prior body')
    placed,parent=link(image,PARENT,body,prior['parent']['relocations'],{134:a})
    for h in controls:
        bad=bytearray(placed)
        struct.pack_into('<i',bad,134,h-PARENT-138)
        require(not compare(bad,image.body(PARENT),parent['relocations'])['relocation_qualified'],'wrong type')
    # A second successful caller and a negative control with the very
    # same Rust symbol. Keep the User call unresolved in the latter.
    expected=HERE.parent/'RE-005-action-expected-180f630'
    records=json.loads((expected/'comparison.json').read_bytes())['records']
    data=(expected/'placed.bin').read_bytes()
    for h,o in ((0x18725f0,79),(0x1841ce0,196)):
        require([h,o] in sites[0],'missing peer site')
        row,=[r for r in records if r['start']==h]
        start=row['source_offset']
        raw=data[start:start+row['end']-h]
        require(digest(raw)==row['source_body_sha256'],'peer input')
        if h==0x18725f0:
            _,other=link(image,h,raw,row['relocations'],{o:a})
            require(other['after']['raw_equal'],'incomplete second caller')
        else:
            bad=bytearray(raw)
            struct.pack_into('<i',bad,o,a-h-o-4)
            rest=[f for f in row['relocations'] if f['offset']!=o]
            mismatch=compare(bad,image.body(h),rest)
            require(not mismatch['relocation_qualified'] and image.operand(h,o)==0x24a5980,
                    'User control')
    for r in (formatter,reader,parent,other):
        print(hex(r['start']),hex(r['end']),r['before']['raw_equal_bytes'],r['after']['raw_equal_bytes'],
              [f['offset'] for f in r['relocations']])
    return dict(target_sha256=rust.SHA,candidates=candidates,frames=frames,observations=observations,
                formatter=formatter,reader=reader,parent=parent,other=other,user_control=mismatch)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    path=HERE/'objects.json'
    if args.objects:
        data=encode(extract(args.objects))
        if args.write:
            path.write_bytes(data)
        require(data==path.read_bytes(),'object drift')
    print(rust.SHA,digest(path.read_bytes()))
    data=encode(run(json.loads(path.read_bytes())))
    path=HERE/'comparison.json'
    if args.write:
        path.write_bytes(data)
    require(data==path.read_bytes(),'replay drift')
    print(path.name,digest(data))
