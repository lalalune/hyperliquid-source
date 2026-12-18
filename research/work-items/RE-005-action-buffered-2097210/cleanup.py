"""RE-005 #3912. Test the MessagePack reader with borrowed content in use."""
import argparse
import json
from pathlib import Path
from buffered import HERE, RMP, JSON, check_frame, compare, digest, encode, extract, require, rust, uw, unwind

DROP = 0x21db4e0
SLOT = 0x64df4a0
OFFSETS = [39,65,91,117,143,182]


def edges(rows, im, root, offsets):
    parent, = [r for r in rows if r['start']==root]
    targets = {int(t):i for t,i in parent['calls'].items() if rows[i]['start']==DROP}
    i, = set(targets.values())
    require(sorted(targets)==offsets, 'drop sites')
    for t in offsets:
        require(im.at(root+t-1,1)==b'\xe8' and im.operand(root,t)==DROP,'wrong callee')
    return rows[i]


def verify(rows, im, node):
    data = json.loads((HERE/'decimal.json').read_bytes())['data']
    prior = data['rmp']
    prior[-1] = json.loads((HERE/'text.json').read_bytes())['leaf']
    offsets = [4258,9202,9283]
    old = edges(prior,im,RMP,offsets)
    peer = edges(data['json'],im,JSON,[3654,5952,6242])
    row = edges(rows,im,RMP,offsets)
    require(len(rows)==20 and len(bytes.fromhex(old['code']))==139,'control')
    for a,b in zip(prior,rows,strict=True):
        ref = peer if a is old else a
        for key in ('code','fields','symbols','start','calls'):
            require(ref[key]==b[key],'section or edge drift '+hex(b['start']))
        require(check_frame(node,ref)==check_frame(node,b),'placed frame')
    require(row['imports']==['_rjem_sdallocx']*6 and row['fields']==[
        dict(offset=t,width=4,kind=9,addend=-4) for t in OFFSETS],'allocator')
    code = bytes.fromhex(row['code'])
    target = im.body(DROP)
    require(len(code)==len(target)==194 and row['lsda'] is None,'extent')
    metric = compare(code,target,row['fields'])
    require(metric['relocation_qualified'],'cleanup')
    for t in OFFSETS:
        require(im.at(DROP+t-2,2)==(b'\xff\x25' if t==182 else b'\xff\x15')
                and im.operand(DROP,t)==SLOT,'wrong GOT reference')
    require(im.pointers[SLOT]==0x635de30,'RELATIVE addend')
    # Flip each guard branch and the final return.
    for t in (27,29,50,55,76,81,102,107,128,133,157,162,193):
        require(not compare(unwind.flip(code,t),target,row['fields'])['relocation_qualified'],'corruption')
    hits = sorted(h for h,end in im.ends.items() if 0x1400000<=h<0x2624460 and end-h==194
                  and compare(code,im.body(h),row['fields'])['relocation_qualified'])
    require(DROP in hits and len(hits)>1,'twin control')
    pads = sorted([list(s) for s in node.frame(RMP)['sites'] if s[2] in (9190,9271)])
    require(pads==[[4185,21,9271,0],[4312,13,9190,0],[8390,25,9190,0]],'landing pads')
    for start,t in [(9190,9202),(9271,9283)]:
        require(im.at(RMP+start,t-start-1)==bytes.fromhex('4989c6488dbc24d8010000'),'cleanup argument')
    require(im.operand(RMP,9210)==0x63f0a50,'resume')
    all_rows = rows + data['json']
    unique = {r['start']:r for r in all_rows}
    metrics = [compare(bytes.fromhex(r['code']),im.body(r['start']),r['fields']) for r in all_rows]
    for index,(r,m) in enumerate(zip(all_rows,metrics,strict=True)):
        require(m['relocation_qualified'] and r['code']==unique[r['start']]['code'],'copy disagreement')
        for t,i in r['calls'].items():
            family = rows if index<len(rows) else data['json']
            require(im.operand(r['start'],int(t))==family[i]['start'],'selected edge')
    totals = dict(pairs=len(all_rows),calls=sum(len(r['calls']) for r in all_rows),
                  fdes=len(unique),hashes=len({r['code'] for r in all_rows}))
    for key in ('bytes','raw_equal','raw_equal_bytes','equal_non_relocation_bytes'):
        totals[key] = sum(m[key] for r,m in zip(all_rows,metrics,strict=True) if unique[r['start']] is r)
    print('both modes',totals)
    print('drop',hex(DROP),len(code),digest(code),'raw',metric['raw_equal_bytes'],
          'fixed',metric['equal_non_relocation_bytes'],'object FDE offset',row['fde_offset'])
    print('candidates',list(map(hex,hits)),'pads',pads,'slot',hex(SLOT),hex(im.pointers[SLOT]))
    print('checked',len(rows),'MessagePack definitions',sum(len(r['calls']) for r in rows),'selected calls')
    return dict(target_sha256=rust.SHA,target_body_sha256=digest(target),start=DROP,end=im.ends[DROP],
                totals=totals,metric=metric,frame=check_frame(node,row),hits=hits,pads=pads,slot=SLOT,addend=im.pointers[SLOT])


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    path = HERE/'cleanup.json'
    if args.objects:
        fresh = json.loads(encode(extract(args.objects,'rmp',im,cleanup=True)))
        result = verify(fresh,im,node)
        if args.write:
            row, = [r for r in fresh if r['start']==DROP]
            path.write_bytes(encode(dict(drop=row,result=result)))
    saved = json.loads(path.read_bytes())
    rows = json.loads((HERE/'decimal.json').read_bytes())['data']['rmp']
    rows[-1] = json.loads((HERE/'text.json').read_bytes())['leaf']
    rows[[r['start'] for r in rows].index(DROP)] = saved['drop']
    require(verify(rows,im,node)==saved['result'],'saved result')
    if args.objects:
        require(result==saved['result'],'rebuild drift')
    print(path.name,digest(path.read_bytes()))
