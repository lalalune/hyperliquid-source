"""RE-005 #3912. Compare all 24 JSON definitions and PC32 records in one build."""
import argparse
import json
import struct
from collections import Counter
from pathlib import Path
from buffered import frame, compare
from errors import EXTRA, HERE, SELECT, baseline, encode, extract, require, rust, uw
import helpers
import referents as ref
from mapend import MAP, SITES
from buffered import check_frame


def graph(root, im, node, units, padded):
    saved = json.loads((HERE/'errors.json').read_bytes())['data']['json']
    prior = baseline('json')
    rows = json.loads(encode(extract(root,'json',im,selection=SELECT|EXTRA,trace=True,units=units)))
    require(len(rows)==24 and len({(r['unit'],r['section']) for r in rows})==24,'definitions')
    raw = fixed = size = 0
    reloc = Counter()
    for r,delta in zip(rows,saved,strict=True):
        h = r['start']
        old = prior.get(h,{})|delta
        # Section numbers and positions of records in .eh_frame depend on the build.
        for k in old.keys() - {'unit','section','fde_offset','cie_offset','fde'}:
            require(old[k]==r[k],f'{h:#x} {k}')
        if h==MAP and padded:
            require(check_frame(node,r)['extra_fde_bytes']==4,'padding control')
            try:
                frame(node,r,h)
            except ValueError:
                print('strict frame comparison rejected the 60-byte FDE')
            else:
                raise ValueError('padded record accepted')
        else:
            frame(node,r,h)
        if 'dispatch' in r:
            base = im.operand(h,26)
            offsets = r['dispatch']
            require(len(offsets)==21 and im.at(base,84)==b''.join(
                struct.pack('<i',h+x-base) for x in offsets),'drop dispatch')
        for t,index in r['calls'].items():
            require(im.operand(h,int(t))==rows[index]['start'],'PLT32 destination')
        code = bytes.fromhex(r['code'])
        m = compare(code,im.body(h),r['fields'])
        require(m['relocation_qualified'],'body')
        raw += m['raw_equal_bytes']
        size += len(code)
        fixed += m['equal_non_relocation_bytes']
        reloc.update(f['kind'] for f in r['fields'])
        print(hex(h),r['unit'],r['section'],len(code),m['raw_equal_bytes'],
              m['equal_non_relocation_bytes'],r['fde_offset'],r['fde'])
    require(fixed+4*sum(reloc.values())==size,'relocation count')
    require(reloc=={2:92,4:173,9:126} and (size,raw,fixed)==(15434,13967,13870),'sample')
    require(sum(len(r['calls']) for r in rows)==122,'edge census')
    print('JSON bytes',size,'raw',raw,'fixed',fixed,dict(reloc))
    # Re-resolve the parent and helper PC32 references in these exact sections.
    selected = helpers.selected('json')|{h:prior[h] for h in SITES}
    keys = {(r['unit'],r['section']):r['start'] for r in rows if r['start'] in selected}
    records = json.loads(encode(ref.extract(root,'json',helpers=keys,helpers_by_va=selected,units=units)))
    ref.verify(records,im,node,helper_rows=selected)
    stored = json.loads((HERE/'referents.json').read_bytes())['objects']
    stored.update(json.loads((HERE/'helpers.json').read_bytes())['objects']['json'])
    for h,group in records.items():
        require(group.keys()==stored[h].keys(),'reference set')
        for t,r in group.items():
            old = stored[h][t]
            for data in (r,old):
                if data['kind']=='location':
                    data['raw'] = data['raw'][:16]+data['raw'][32:]
                if 'body' in data:
                    body = data['body']
                    del body['cie_offset'],body['fde_offset']
                    body['fde'] = body['fde'][:8]+body['fde'][16:]
            require(r==old,'PC32 referent drift')
    require(sum(map(len,records.values()))==90 and sum('dispatch' in r for r in rows)==2,'PC32 coverage')
    print('PC32 parent and helper records',sum(map(len,records.values())))
    print('in-lane PLT32',sum(len(r['calls']) for r in rows),'target',rust.SHA)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root',type=Path)
    parser.add_argument('units',type=int)
    parser.add_argument('--padded-control',action='store_true')
    args = parser.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    graph(args.root,im,node,args.units,args.padded_control)
