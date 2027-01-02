"""RE-010 #3925. Compare a typed vault diagnostic and its three writer methods."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
DEBUG = WORK / 'RE-010-i3925-vaults-debug-tables'
lib = runpy.run_path(str(WORK / 'RE-010-i3925-vaults-visitors/check.py'))
v, extents, read, refs, relative, masked, hits, unwind, place = (
    lib[k] for k in 'v extents read refs relative masked hits unwind place'.split())
ROOT = 0x41ca680
KEYS = ('row', 'table', 'template', 'write', 'suffix')
METHODS = ('str', 'char', 'fmt')
WIDTHS = dict(outer=120, row=165, str=73, char=251, fmt=19)


def objects(path, syms):
    found = {}
    for file in sorted(path.glob('limited.limited.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(file.read_bytes()))
        tab = elf.get_section_by_name('.symtab')
        for name, role in syms.items():
            for sym in tab.get_symbol_by_name(name) or []:
                if not sym['st_size']:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                assert role not in found and sym['st_value'] == 0
                assert sym['st_size'] == sec.data_size == WIDTHS[role]
                rs = []
                rela = elf.get_section_by_name('.rela'+sec.name)
                for r in rela.iter_relocations() if rela else ():
                    ref = tab.get_symbol(r['r_info_sym'])
                    kind = r['r_info_type']
                    assert kind in (2, 9, 4) and r['r_addend'] == -4
                    symbol = ref.name or elf.get_section(ref['st_shndx']).name
                    rs.append(dict(offset=r['r_offset'], addend=-4, kind=kind, symbol=symbol))
                found[role] = (sec.data(), rs)
    assert found.keys() == WIDTHS.keys()
    return found


def table(mem, addr, rel):
    assert read(mem, addr, 48) == struct.pack('<6Q', 0, 16, 8, 0, 0, 0)
    assert not any(addr+i in rel for i in (0, 8, 16))
    return {k:rel[addr+24+i*8] for i,k in enumerate(METHODS)}


def build(path):
    mem = (path/'limited').read_bytes()
    fs, rel = extents(mem), refs(mem)
    tab = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    symbols = [s for s in tab.iter_symbols() if s['st_size'] and s['st_info']['type']=='STT_FUNC']
    root, = (s['st_value'] for s in symbols if 'LimitedDisplay' in s.name)
    dest = dict(zip(KEYS, [relative(mem, root+i) for i in (26,38,45,61,103)]))
    starts = dict(outer=root, row=dest['row'], **table(mem,dest['table'],rel))
    assert read(mem,dest['template'],2)==b'\xc0\0' and read(mem,dest['suffix'],5)==b'[...]'
    names = {}
    for k,q in starts.items():
        name, = (s.name for s in symbols if s['st_value']==q and s['st_size']==WIDTHS[k])
        names[name] = k
    models = objects(path,names)
    b,rs = models['outer']
    assert [(r['offset'],r['kind']) for r in rs] == [(26,2),(38,2),(45,2),(61,9),(103,2)]
    assert names[rs[0]['symbol']] == 'row' and 'fmt5write' in rs[3]['symbol']
    assert [r['symbol'] for r in models['fmt'][1]] == [rs[1]['symbol'],rs[3]['symbol']]
    assert [(r['offset'],r['kind']) for r in models['fmt'][1]] == [(9,2),(15,9)]
    assert not models['str'][1] and not models['char'][1]
    for k,q in starts.items():
        assert fs[q]['end']==q+WIDTHS[k]
        body,fields = models[k]
        keys = KEYS if k=='outer' else ('table','write') if k=='fmt' else ()
        if k=='row':
            assert masked(body,fields,read(mem,q,len(body)))
            continue
        for r,key in zip(fields,keys,strict=True):
            r['role'] = key
        assert place(body,fields,q,dest)==read(mem,q,len(body))
    return mem,models,starts


def predict(data, fs, models):
    assert fs[0x44a97b0]['end']==0x44aad40
    assert read(data,0x44aa33b,3)==b'\x48\x8d\x05' and relative(data,0x44aa33e)==ROOT
    label = relative(data,0x44aa355)
    msg = read(data,label,116)
    assert msg.endswith(b'user_state: \xc0\x01]\x00') and b'ledger_change:' in msg
    # Exclude the outer slot. Adjacent wrappers must agree independently.
    outer, slots = models['outer']
    common = []
    for sibling in (ROOT-128, ROOT+128, ROOT+384):
        assert fs[sibling]['end']==sibling+120 and masked(outer,slots,read(data,sibling,120))
        common.append([relative(data,sibling+r['offset']) for r in slots[1:]])
    assert common[0]==common[1]==common[2]
    row,fields = models['row']
    inner, = hits(data,fs,row,fields)
    assert inner==0x44dbab0
    dst = dict(zip(KEYS,[inner]+common[0]))
    assert read(data,dst['template'],2)==b'\xc0\0' and read(data,dst['suffix'],5)==b'[...]'
    rel = refs(data)
    assert rel[dst['write']]==0x1680500
    return dst, table(data,dst['table'],rel), label, msg.hex()


def check(args):
    a,b = args.dirs
    assert a.resolve()!=b.resolve()
    local,models,starts = build(a)
    assert (local,models,starts)==build(b)
    data = v.load_target()
    fs,src = extents(data),extents(local)
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    off = ROOT-text['sh_addr']+text['sh_offset']
    dest,methods,label,msg = predict(data[:off]+bytes(120)+data[off+120:],fs,models)
    print(v.TARGET_SHA256, 'two builds', v.sha(local))
    print('caller 0x44aa33b template',hex(label),'operands', {k:hex(x) for k,x in dest.items()})
    proof = json.loads((DEBUG/'records.json').read_bytes())
    assert proof['target_sha256']==v.TARGET_SHA256
    prior, = (r for r in proof['records'] if r['start']==dest['row'])
    raw,placed,records = b'',b'',[]
    for role,x in dict(outer=ROOT,row=dest['row'],**methods).items():
        body,rs = models[role]
        n = len(body)
        assert fs[x]['end']==x+n
        target = read(data,x,n)
        if role=='row':
            assert v.sha(body)==prior['object_sha256']
            assert [(r['offset'],r['kind']) for r in rs]==[(r['offset'],r['kind']) for r in prior['slots']]
            for i,r in enumerate(rs):
                r['role']=str(i)
            bindings = {str(i):addr for i,addr in enumerate(prior['predicted'])}
        else:
            bindings = {r['role']:dest[r['role']] for r in rs}
        linked = place(body,rs,x,bindings)
        assert linked==target and masked(body,rs,target)
        assert not masked(body,rs,target[:-1]) and not masked(body,rs,read(data,x+1,n))
        for key,value in bindings.items():
            assert place(body,rs,x,bindings | {key:value+1})!=target
        for j in range(n):
            bad = bytearray(target)
            bad[j] ^= 1
            assert masked(body,rs,bad)==(j in v.mask_of(rs)) and bad!=linked
        if role=='outer':
            wrong = relative(data,0x41ca800+26)
            assert wrong==0x44dbc00 and place(body,rs,x,bindings | dict(row=wrong))!=target
            assert hits(data,fs,linked,[])==[ROOT]
            # Replay the earlier String candidate without modifying its registry row.
            path = WORK/'RE-009-node115-abci-diagnostic-placement/linked.bin'
            sibling = path.read_bytes()[759:879]
            assert sibling==read(data,0x41ca800,120) and masked(body,rs,sibling)
            assert sum(u==w for u,w in zip(sibling,target))==110
            assert place(body,rs,0x41ca800,bindings | dict(row=wrong))==sibling
            print('String sibling 0x41ca800 agrees at 110/120 bytes before typed placement')
        frame = unwind(local,src[starts[role]],data,fs[x])
        before = sum(u==w for u,w in zip(body,target))
        print(role,hex(x),before,'->',n,'fields',len(rs),'frame equal')
        records.append(dict(role=role,start=x,end=x+n,offset=len(raw),fields=rs,
                            bindings=bindings,raw_before=before,raw_after=n,
                            object_sha256=v.sha(body),placed_sha256=v.sha(linked),
                            source_frame=src[starts[role]],target_frame=fs[x],unwind=frame))
        raw+=body
        placed+=linked
    print('String substitution, displaced targets, shifts, truncation and byte corruptions rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,caller=0x44aa33b,template=label,message_hex=msg,
               writer=methods,records=records)
    files={'records.json':(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode(),
           'object.bin':raw,'placed.bin':placed}
    for name,blob in files.items():
        if args.write:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes()==blob


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    parser=argparse.ArgumentParser()
    parser.add_argument('dirs',nargs=2,type=Path)
    parser.add_argument('--write',action='store_true')
    check(parser.parse_args())
