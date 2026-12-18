"""RE-005 #3912. Compare the JSON MapDeserializer::end unwind record across CGU counts."""
import argparse
import json
from pathlib import Path
from buffered import HERE, demangle, check_frame, compare, digest, encode, frame, require, rust, uw
from errors import baseline

MAP, DROP = 0x21def40,0x21d8eb0
SITES = {0x20f4fe0:1759,0x2115190:3625}
CONFIG = ('16','8','24','12','14','extra','less','u32','u16','u8',
          'borrow-u32','borrow-u16','borrow-u8','BackstopLiquidator','PriorityTracker','CloidTracker',
          '20','28','32','inline')
PADDED = {'28','32','16','24','extra','u8','borrow-u32','borrow-u16','borrow-u8','BackstopLiquidator','PriorityTracker','CloidTracker'}
MISSES = {"less":{0x20f4fe0:(3233,1784),0x2115190:(7511,3610)},
          "12":{0x20f4fe0:(4182,2742),0x2115190:(5421,2900)},
          "14":{0x20f4fe0:(4382,2742),0x2115190:(5754,2845)}}
MISSES['20'] = MISSES['less']
REVERSED = {'u32','u16','u8','borrow-u32','borrow-u16','borrow-u8','BackstopLiquidator','PriorityTracker'}
BASE = baseline('json')


def capture(root,case):
    units = int(case) if case.isdigit() else (24 if case=='inline' else 16)
    paths = sorted((root/'json'/rust.TRIPLE/'release/deps').glob('family_b_bin-*.family_b-*.rcgu.o.rcgu.o'))
    require(len(paths)==units,'unit count')
    found = {}
    for index,path in enumerate(paths):
        obj = uw.Object(path.read_bytes())
        for names,i,v,n in obj.functions():
            for h in (*SITES,MAP):
                if not any(('MapDeserializer' in s or ('deserialize_struct' in s and
                          ('GasAuctionChangeParams' in s or 'NewPriorityRateDelayParams' in s)))
                           and demangle(s).split('.llvm.')[0] in BASE[h]['symbols'] for s in names):
                    continue
                require(h not in found and v==0,'ambiguous symbol')
                found[h] = obj,i,n,index
    obj,i,n,index = found[MAP]
    require(set(found)==({MAP} if units==8 else {MAP,*SITES}),'caller selection')
    for t in (87,140):
        k,s,a = obj.relocations(i)[t]
        _,_,j,v,size = obj.syms[s]
        require(k==4 and a==-4 and v==0 and size==445,'drop link')
        require(found.setdefault(DROP,(obj,j,size,index))==(obj,j,size,index),'different drop')
    for h,off in SITES.items():
        if h in found:
            ob,j,_,_ = found[h]
            if case in MISSES:
                off = MISSES[case][h][1]
            k,s,a = ob.relocations(j)[off]
            require(ob is obj and k==4 and a==-4 and ob.syms[s][2:4]==(i,0),'parent edge')
    result = {}
    for h,(ob,j,size,u) in found.items():
        code,mask = ob.body(j,0,size)
        if case in MISSES and h in SITES:
            result[h] = dict(section=j,unit=u,length=size,body_sha256=digest(code),
                             map_call=MISSES[case][h][1])
            continue
        fields = [dict(offset=t,kind=k,addend=a,width=4)
                  for t,(k,s,a) in sorted(ob.relocations(j).items())]
        require(mask==tuple((r['offset'],4) for r in fields) and fields==BASE[h]['fields'],
                'section mask '+hex(h))
        if code.hex()!=BASE[h]['code']:
            require(case in REVERSED and h in SITES and len(code)*2==len(BASE[h]['code']),
                    'section drift '+hex(h))
        fr = ob.frame(j,0)
        sh,start,stop,(cie,_),back = ob._sites[j,0]
        rec = ob.section(sh)
        require(fr['range']==size,'range')
        result[h] = dict(unit=u,section=j,alignment=ob.sh[sh][8],section_size=len(rec),
                         fde_offset=start,cie_offset=back,cie=cie.hex(),fde=rec[start:stop].hex(),
                         personality=fr['personality'],lsda=fr['lsda'].hex() if fr['lsda'] else None)
        if code.hex()!=BASE[h]['code']:
            result[h]['candidate'] = code.hex()
    if case in ('24','inline'):
        drivers = []
        for names,j,v,size in obj.functions():
            if any('records' in s and demangle(s).split('.llvm.')[0]=='family_b::records::run'
                   for s in names):
                _,start,stop,_,_ = obj._sites[j,v]
                drivers.append([size,start,stop-start])
        result[MAP]['records_run'] = drivers
    return result


def verify(rows,case,im,node):
    units = int(case) if case.isdigit() else (24 if case=='inline' else 16)
    observed = {}
    require(set(map(int,rows))==({MAP,DROP} if units==8 else {MAP,DROP,*SITES}),'sample')
    for key,row in rows.items():
        h = int(key)
        source = bytes.fromhex(BASE[h]['code'])
        if case in MISSES and h in SITES:
            require((row['length'],row['map_call'])==MISSES[case][h]
                    and len(source)!=row['length'],'negative extent')
            print(case,hex(h),'extent miss',row['length'],len(source),row['body_sha256'])
            continue
        require(('candidate' in row)==(case in REVERSED and h==0x20f4fe0),'candidate set')
        if 'candidate' in row:
            source = bytes.fromhex(row['candidate'])
        m = compare(source,im.body(h),BASE[h]['fields'])
        if 'candidate' in row:
            require(h==0x20f4fe0 and case in REVERSED and not m['relocation_qualified'],'negative text')
            # Diagnostic only. Retain all differing bytes and the failed metric.
            original = im.body(h)
            diff = m['non_relocation_difference_offsets']
            require(len(diff)==50 and min(diff)==1665 and max(diff)==1717 and
                    original[1665:1678]==source[1705:1718] and
                    original[1678:1698]==source[1685:1705] and
                    original[1698:1718]==source[1665:1685],'gas select order')
        else:
            require(m['relocation_qualified'],'text')
        size = len(row['fde'])//2
        after = row['section_size']-row['fde_offset']-size
        require(row['alignment']==8 and after>=0 and row['section_size']%8==0,'section extent')
        if h==MAP:
            require((size==60 and after==0 and case in PADDED) or (size==56 and case not in PADDED),'frame extent')
        if h in SITES:
            require(im.operand(h,SITES[h])==MAP,'map call')
        if h==DROP:
            require({im.operand(MAP,t) for t in (87,140)}=={DROP},'cleanup')
        if h==MAP:
            if case in ('24','inline'):
                require(row['records_run']==([[1334,3408,76]] if case=='24' else []),'records driver')
                print(case,'records::run size, FDE offset, FDE length',row['records_run'])
            require(row['fde_offset']%4==0,'unaligned FDE')
            # A length-preserving corruption in the CFA program must fail.
            changed = bytearray.fromhex(row['fde'])
            changed[23] ^= 1
            test = row|{'fde':changed.hex()}
            try:
                if case in PADDED:
                    check_frame(node,test|{'start':h})
                else:
                    frame(node,test,h)
            except ValueError:
                pass
            else:
                raise ValueError('unwind corruption accepted')
        observed[h] = dict(source=digest(source),metric=m,frame=check_frame(node,row|{'start':h}) if case in PADDED else frame(node,row,h))
        print(case,hex(h),len(source),m['raw_equal_bytes'],m['equal_non_relocation_bytes'],
              'FDE',row['fde_offset'],size,'following',after)
    return observed


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',nargs=len(CONFIG),type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    path = HERE/'mapend.json'
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    if args.objects:
        data = json.loads(encode({n:capture(d,n) for n,d in zip(CONFIG,args.objects,strict=True)}))
    else:
        require(not args.write,'objects required')
        data = json.loads(path.read_bytes())['data']
    results = {n:verify(data[str(n)],n,im,node) for n in CONFIG}
    report = encode(dict(target_sha256=rust.SHA,data=data,results=results))
    if args.write:
        path.write_bytes(report)
    if args.objects and report!=path.read_bytes():
        # Keep the canonical records after checking section alignment and
        # back-pointers in each build. The order of unrelated sections varies.
        saved = json.loads(path.read_bytes())
        for n in CONFIG:
            before = saved['data'][str(n)]
            require(encode(verify(before,n,im,node))==encode(saved['results'][str(n)]),'saved frames')
            for h,x in before.items():
                y = data[str(n)][h]
                if x!=y:
                    print(n,hex(int(h)),'section/offset',x['section'],x.get('fde_offset'),y['section'],y.get('fde_offset'))
                for r in (x,y):
                    del r['section']
                    if 'fde' not in r:
                        continue
                    del r['fde_offset'],r['cie_offset']
                    r['fde'] = r['fde'][:8]+r['fde'][16:]
        require(encode(saved)==encode(dict(target_sha256=rust.SHA,data=data,results=results)),'rebuild drift')
    else:
        require(report==path.read_bytes(),'map drift')
    print(path.name,digest(report))
