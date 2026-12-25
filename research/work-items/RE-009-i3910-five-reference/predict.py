#!/usr/bin/env python3
"""Compute five root bodies with their text, padding and FDEs erased."""
from bisect import bisect_right
from itertools import permutations
import json
from pathlib import Path
import struct
import sys

from inputs import HERE, WORK
sys.path.insert(0,str(WORK/'RE-009-i3910-props-link'))
import image
from image import check, one, sha

FOLDS = (0x3d4bb90,0x3d4be10,0x3d4c090)
DELETE, BATCH = 0x3d4c310,0x3d4c440
GROUP = (*FOLDS,DELETE,BATCH)
CALLERS = dict(slot=0x3c282bf,account=0x3c27fdf,contract=0x3c2859f)


def predict(img,d):
    src = d['functions']
    natives = {}
    matches,edges = {},[]

    def hits(label,row):
        a = img.matches(bytes.fromhex(row['raw']),[x[0] for x in row['fields']])
        matches[label] = list(map(hex,a))
        return a

    def edge(va,off):
        place = va+off
        outer = img.ordered[bisect_right(img.ordered,place)-1]
        ins = one(i for i in img.code(outer) if i.address+i.size==place+4)
        check(ins.mnemonic=='call' and ins.bytes[0]==232,'external direct call')
        target = image.at_target(img.at(place,4),place,0)
        edges.append([hex(outer),hex(place),hex(target)])
        return target

    for name,entry in d['native'].items():
        va = int(entry['start'],16)
        check(sha(img.at(va,img.sizes[va]))==entry['sha256'],'external definition '+name)
        natives[name] = va
    natives['sdallocx'] = natives['_rjem_sdallocx']

    # These incoming calls are *inputs*. Removing all six preserves the
    # earlier whole-family ambiguity, even though the direct callees match.
    scans,chosen,chains = {},{},{}
    for lane,pc in CALLERS.items():
        scan = one(hits(lane,src[lane]))
        check(edge(pc,1)==scan,'typed constructor')
        names = src[lane+'_fold']['symbol']
        calls = [o for o,n,*_ in src[lane]['fields'] if n.removeprefix('.text.')==names]
        check(len(calls)==2, 'fold sites')
        fold = one({edge(scan,o) for o in calls})
        check(fold in FOLDS, 'incoming fold')
        chosen[fold] = lane
        scans[lane] = dict(start=hex(scan),calls=calls,role=hex(fold))
        typed = d['driver'][lane]
        consume = one(hits(lane+'.consume',typed['consume']))
        bridge = one(hits(lane+'.bridge',typed['bridge']))
        bc = one(o for o,role in typed['bridge']['fields'] if role=='consume')
        check(edge(bridge,bc)==consume, 'typed consumer')
        off = one(o for o,role in typed['extend']['fields'] if role=='bridge')
        dispatch = one(a for a in hits(lane+'.extend',typed['extend']) if edge(a,off)==bridge)
        chains[lane] = [dispatch,bridge,consume]
    check(len(chosen)==3 and len({v[0] for v in chains.values()})==3,'injective lanes')

    # No dependency on the account-delete operands for the batch, or vice versa.
    check(edge(0x3c27ce8,1)==DELETE and edge(0x3c27ee9,1)==BATCH,'outside callers')
    account = edge(0x3d48970,28)
    check(img.sizes.get(account)==d['account_key']['bytes'] and
          sha(img.at(account,img.sizes[account]))==d['account_key']['sha256'],'address key')
    key = edge(0x3d48700,23)
    concat = edge(0x3d48700,68)
    release = edge(0x3d48700,289)
    check(key in hits('slot_key',d['visitor']['slot']) and
          concat in hits('concat',d['visitor']['db_table_delete_join']) and
          release in hits('pair_drop',d['visitor']['db_table_delete_drop_pair']), 'shared key helpers')
    check(edge(0x3d48970,73)==concat and edge(0x3d48970,358)==release,'shared helpers')
    write = one(hits('write',d['write']))
    check(sha(img.at(write,img.sizes[write]))==d['write']['sha256'],'DB write')
    prefix = one(hits('prefix',src['prefix']))
    error = edge(prefix,0x3c7)
    iterator = one(a for a in hits('iterator_drop',d['iterator_drop']) if edge(a,276)==error)
    by_role = {'account_delete':{56:account,103:concat,203:write,260:release},
               'slot_batch':{292:key,337:concat,436:iterator,468:write,550:release,574:iterator}}
    rows,buf = [],bytearray()
    for a in GROUP:
        if a in FOLDS:
            lane = chosen[a]
            role = lane+'_fold'
            row = src[role]
            direct = {151:chains[lane][0]}
        else:
            role = 'slot_batch' if a==BATCH else 'account_delete'
            row = d[role]
            direct = by_role[role]
        raw = bytes.fromhex(row['raw'])
        body,fields = bytearray(raw),[]
        for o,name,kind,add in row['fields']:
            check(add==-4 and not any(raw[o:o+4]),'expected compiler field')
            if kind==4:
                dest = img.plt[name] if name=='_Unwind_Resume' else direct[o]
                to = name if name=='_Unwind_Resume' else hex(dest)
            else:
                check(kind==9,'field kind')
                if name=='memcpy':
                    dest = one(a for a in img.got if img.imports.get(a)==name)
                    to = name
                else:
                    dest = one(a for a in img.got if img.dyn.get(a)==natives[name])
                    to = hex(natives[name])
            struct.pack_into('<i',body,o,dest+add-a-o)
            fields.append(dict(offset=o,kind=kind,to=to,destination=hex(dest)))
        rows.append(dict(start=hex(a),role=role,size=len(body),object_sha256=sha(raw),
                         placed_sha256=sha(body),fields=fields))
        buf.extend(body)
    record = dict(target=image.DIGEST,rows=rows,sha256=sha(buf),
                  outer_calls=edges,scans=scans,without_scans=list(permutations(CALLERS)),
                  helper_chains={k:list(map(hex,v)) for k,v in chains.items()},matches=matches,
                  hidden=[list(map(hex,k)) for k in img.hidden])
    return (json.dumps(record,sort_keys=True,indent=2)+'\n').encode(), bytes(buf)


if __name__=='__main__':
    image.GROUP = GROUP
    img = image.Outside()
    record,code = predict(img,json.loads((HERE/'inputs.json').read_text()))
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True,parents=True)
    (out/'prediction.json').write_bytes(record)
    (out/'predicted.bin').write_bytes(code)
    print('five predictions',len(code),sha(code))
