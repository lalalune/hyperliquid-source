"""RE-005 #3912. Keep a second caller of the MessagePack string reader."""
import argparse
import json
from pathlib import Path
from buffered import HERE, SELECT, check_frame, compare, digest, encode, extract, require, rust, uw

LEAF = 0x200e0c0


def verify(rows,im,node):
    prior = json.loads((HERE/'decimal.json').read_bytes())['data']['rmp']
    require(len(rows)==len(prior)==20 and len(bytes.fromhex(prior[-1]['code']))==295,'control')
    for a,b in zip(prior[:-1],rows[:-1],strict=True):
        for key in ('code','fields','symbols','start','calls'):
            require(a[key]==b[key],'caller drift')
        if 'fde' in a:
            require(check_frame(node,a)==check_frame(node,b),'placed frame drift')
    parent = rows[-2]
    row = rows[-1]
    require(parent['start']==0x2121060 and parent['calls']=={'47':19,'93':19} and
            row['start']==LEAF and row['symbols']==prior[-1]['symbols'],'leaf binding')
    code = bytes.fromhex(row['code'])
    require(digest(code)=='16e6a39893c8c73bf9ac0a3d1aa48fd75934c5916ee2b899a770855dae83fc36',
            'Wave 13 cross-check')
    target = im.body(LEAF)
    fields = row['fields']
    m = compare(code,target,fields)
    require(m['relocation_qualified'] and len(fields)==12,'string body')
    sites = {f['offset'] for f in fields if f['kind']==4 and f['addend']==-4
             and im.operand(LEAF,f['offset']) in SELECT}
    require(sites==set(map(int,row['calls']))=={215,255,278},'leaf edges')
    for t,i in row['calls'].items():
        expected = 0x21df0a0 if t=='255' else 0x21d8eb0
        require(im.operand(LEAF,int(t))==rows[i]['start']==expected,'leaf link')
    # The return pointer travels through r14. The 295-byte control omits this move.
    at = code.index(bytes.fromhex('4989fe'))
    require(at<24 and code[at:at+3]==target[at:at+3] and
            not compare(code[:at]+bytes([code[at]^1])+code[at+1:],target,fields)['relocation_qualified'],
            'return pointer')
    print(hex(LEAF),len(code),digest(code),m['raw_equal_bytes'],m['equal_non_relocation_bytes'],
          'save at',at,'calls',sorted(sites),'FDE offset',row['fde_offset'])
    return dict(target_sha256=rust.SHA,start=LEAF,end=im.ends[LEAF],target_body_sha256=digest(target),
                frame=check_frame(node,row),metric=m)


if __name__=='__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--objects',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    path = HERE/'text.json'
    if args.objects:
        fresh = json.loads(encode(extract(args.objects,'rmp',im)))
        result = verify(fresh,im,node)
        if args.write:
            path.write_bytes(encode(dict(leaf=fresh[-1],result=result)))
    saved = json.loads(path.read_bytes())
    rows = json.loads((HERE/'decimal.json').read_bytes())['data']['rmp']
    rows[-1] = saved['leaf']
    require(encode(verify(rows,im,node))==encode(saved['result']),'saved comparison')
    if args.objects:
        require(encode(result)==encode(saved['result']) and all(fresh[-1][key]==rows[-1][key]
                for key in ('code','fields','symbols','calls')),'clean rebuild')
    print(path.name,digest(path.read_bytes()))
