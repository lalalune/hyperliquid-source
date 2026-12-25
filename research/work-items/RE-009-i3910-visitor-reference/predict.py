#!/usr/bin/env python3
"""Freeze PC-relative operands with four complete text and FDE ranges inaccessible."""
from bisect import bisect_right
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-009-i3910-props-link'))
import image
from image import check, one, sha

LANES = ('slot', 'account', 'contract', 'delete')
START = dict(zip(LANES, (0x3d4a640, 0x3d4acf0, 0x3d4b410, 0x3d4c6a0)))
CALLS = dict(slot=0x3c282bf, account=0x3c27fdf, contract=0x3c2859f, delete=0x3c27a20+344)
WIDTH = dict(prefix=96, slot=88, account=96, contract=40)


def predict(img, data):
    src, visitor = data['functions'], data['visitor']
    seen, edges = {}, []

    def matches(label, shape):
        result = img.matches(bytes.fromhex(shape['raw']), [f[0] for f in shape['fields']])
        seen[label] = list(map(hex, result))
        return result

    def edge(start, off):
        where = start + off
        caller = img.ordered[bisect_right(img.ordered, where)-1]
        ins = one(i for i in img.code(caller) if i.address+i.size == where+4)
        check(ins.mnemonic in ('call','lea','mov','jmp') and
              (ins.bytes[0] in (232,233) or 'rip' in ins.op_str), 'not a PC-relative field')
        dest = image.at_target(img.at(where,4), where, 0)
        edges.append([hex(caller), hex(where), hex(dest)])
        return dest

    def got(addr):
        return one(a for a in img.got if img.dyn.get(a)==addr)

    def imported(name):
        return one(a for a in img.got if img.imports.get(a)==name)

    # These caller locations are outside all measured extents.
    for kind, pc in CALLS.items():
        check(img.at(pc,1)==b'\xe8' and edge(pc,1)==START[kind], 'caller '+kind)
        if kind != 'delete':
            check(img.at(pc-11,5)==b'\xba'+struct.pack('<i', 1_000_000), 'scan capacity')

    native = {}
    for name,row in data['native'].items():
        a = native[name] = int(row['start'],16)
        check(sha(img.at(a,img.sizes[a]))==row['sha256'], 'external definition '+name)

    # Outside prefix scan anchors three shared targets, including duplicate
    # destructor and source-location candidates. No use of its registration.
    prefix = one(matches('prefix',src['prefix']))
    check(edge(0x3c27d33,1)==prefix, 'prefix caller')
    loc = edge(prefix,0x3a7)
    locations = img.locations(data['vendor']['path'].encode(),109,51)
    seen['locations'] = list(map(hex,locations))
    check(loc in locations,'iterator location')
    iterator = edge(prefix,0x3df)
    options = edge(prefix,0x40a)
    check(options in matches('options',src['options']) and
          iterator in matches('iterator',src['iterator']) and edge(prefix,0x3fb)==iterator,
          'shared prefix cleanup')
    arc = got(native['arc_release'])
    drop = one(a for a in matches('code_drop',src['code_drop']) if edge(a,52)==arc)
    names = {src[k]['symbol']: a for k,a in [('iterator',iterator),('options',options),('code_drop',drop)]}
    names.update(iterator_location=loc,_Unwind_Resume=img.plt['_Unwind_Resume'])

    # First-use GOT order of four distinct grow_one monomorphs. Two strides
    # alias the same function, but prefix pins which slot is already used.
    for size in set(WIDTH.values()):
        fn = native['growth'+str(size)]
        check(any(i.mnemonic=='mov' and i.op_str==f'r9d, {size:#x}' for i in img.code(fn)),
              'row layout')
    linked = [native['growth'+str(size)] for size in WIDTH.values()]
    base = one(a for a in img.got if [img.dyn.get(a+8*j) for j in range(4)]==linked)
    check(edge(prefix,0x2c2)==base, 'prefix first-use slot')
    grow = {name:base+8*j for j,name in enumerate(WIDTH)}
    folds = {}
    for lane in LANES[:-1]:
        decode = lane+'_decode'
        names[src[decode]['symbol']] = one(matches(decode,src[decode]))
        # The folds stay visible here. The consumer and bridge are typed.
        # Both the extend and the fold have multiple near copies.
        d = data['driver'][lane]
        use = one(matches(lane+'.consume',d['consume']))
        bridge = one(matches(lane+'.bridge',d['bridge']))
        reach = one(o for o,role in d['bridge']['fields'] if role=='consume')
        check(edge(bridge,reach)==use, 'consumer')
        call = one(o for o,role in d['extend']['fields'] if role=='bridge')
        ext = one(a for a in matches(lane+'.extend',d['extend']) if edge(a,call)==bridge)
        fold = src[lane+'_fold']
        off = one(o for o,s,*_ in fold['fields'] if s.removeprefix('.text.')==src[lane+'_extend']['symbol'])
        chosen = one(a for a in matches(lane+'.fold',fold) if edge(a,off)==ext)
        names[fold['symbol']] = chosen
        folds[lane] = list(map(hex,(chosen,ext,bridge,use)))
    check(len({v[0] for v in folds.values()})==3, 'fold assignment')

    # Distinct slot and contract reads share the concat and drop helpers.
    # The slot read also binds the unique 52-byte composite key encoder.
    key, join, cleanup = (edge(0x3d48700,o) for o in (23,68,289))
    check(key in matches('slot_key',visitor['slot']) and
          join in matches('concat',visitor['db_table_delete_join']) and
          cleanup in matches('pair_drop',visitor['db_table_delete_drop_pair']), 'key helpers')
    check(edge(0x3d48830,68)==join and edge(0x3d48830,301)==cleanup, 'independent read')
    write = one(matches('write',data['write']))
    check(sha(img.at(write,img.sizes[write]))==data['write']['sha256'], 'independent write')
    direct_delete = {37:key,84:join,184:write,241:cleanup}
    rows, result = [], bytearray()
    for lane,start in START.items():
        obj = visitor[lane] if lane=='delete' else src[lane]
        body = bytearray.fromhex(obj['raw'])
        fields = []
        for off,raw,kind,addend in obj['fields']:
            check(addend==-4 and not any(body[off:off+4]), 'object RELA')
            name = raw.removeprefix('.text.')
            if kind==9:
                if '8grow_one17h' in name:
                    dest = grow[lane]
                elif '9drop_slow17h' in name:
                    check(lane=='contract' and 'Arc$LT$' in name, 'handle')
                    dest = arc
                elif name in ('memcpy','bcmp'):
                    dest = imported(name)
                else:
                    dest = got(native[name])
                to = img.imports.get(dest) or hex(img.dyn[dest])
            else:
                check(kind in (2,4), 'other field kind')
                dest = direct_delete[off] if lane=='delete' and off in direct_delete else names[name]
                to = name if name=='_Unwind_Resume' else hex(dest)
            struct.pack_into('<i',body,off,dest+addend-start-off)
            fields.append(dict(offset=off,kind=kind,slot_or_entry=hex(dest),to=to))
        rows.append(dict(lane=lane,start=hex(start),bytes=len(body),object_sha256=sha(bytes.fromhex(obj['raw'])),
                         sha256=sha(body),fields=fields))
        result.extend(body)
    detail = dict(target=image.DIGEST,excluded=[list(map(hex,x)) for x in img.hidden],
                  growth={k:hex(v) for k,v in grow.items()},edges=edges,
                  candidates=seen,fold_chains=folds,rows=rows,sha256=sha(result))
    return (json.dumps(detail,sort_keys=True,indent=2)+'\n').encode(), bytes(result)


if __name__=='__main__':
    image.GROUP = tuple(START.values())
    view = image.Outside()
    data = json.loads((HERE/'inputs.json').read_text())
    text,body = predict(view,data)
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True,parents=True)
    (out/'prediction.json').write_bytes(text)
    (out/'predicted.bin').write_bytes(body)
    print('independent prediction',len(body),sha(body),flush=True)
