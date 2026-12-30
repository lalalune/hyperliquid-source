"""RE-012 sender family. Only static objects and authenticated target bytes."""
import json
from pathlib import Path
import runpy
import sys

here = Path(__file__).resolve().parent
prior = here.parent / 'RE-012-i3911-metered-send'
lib = runpy.run_path(str(prior / 'stored/check.py'))
base = lib['base']
im = base['image']()
frames = {r['start']: r for r in base['eh_frame_records'](
    im.blob, base['sections'](im.blob))[1]}
print('RE-012 #3911', base['SHA256'])
for site in base['incoming'](im, frames):
    print('xref', hex(site['call']), site['raw'], hex(site['dest']), site['source'])
old = json.loads((prior / 'records.json').read_text(encoding="utf-8"))['records'][:2]
old += json.loads((prior / 'stored/records.json').read_text(encoding="utf-8"))['rows'][:1]
assert im.imports[base['copy']] == 'memcpy'
for slot in (base['abort'], base['panic']):
    assert im.relative()[slot] == base['got'][slot][1]

# Relative PCs from the two independent decodes. Split points delimit
# wake fallthrough, closed copy, predicate, payload move and epilogue.
layout = {
    64: ((337,339,391,410,481), (337,344,396,413,484)),
    176: ((289,291,318,330,376), (289,293,320,330,376)),
    48: ((289,291,321,330,378), (289,293,323,330,378)),
}


def split(raw, bounds, rebuilt, width):
    wake, closed, test, move, ep = bounds
    ins = list(lib['md'].disasm(raw, 0))
    by = {i.address: i for i in ins}
    assert sum(i.size for i in ins) == len(raw)
    assert all(x in by for x in bounds)
    def ops(a,b):
        return [(i.mnemonic, i.op_str) for i in ins if a <= i.address < b]
    success = wake if rebuilt else move-4
    ret = [('mov','al, 5'), ('jmp',hex(ep))]
    assert ops(wake,closed) == (ret if rebuilt else [('jmp',hex(success))])
    assert ops(ep,ep+1)[0][0] == 'add'
    pred = {
        64: [('movabs','rdx, 0x8000000000000004'), ('cmp','rcx, rdx')] if rebuilt
            else [('movabs','rax, 0x8000000000000004'), ('cmp','rcx, rax')],
        48: [('cmp','cl, 2')],
        176: [('mov','rcx, r12'), ('neg','rcx')] if rebuilt
             else [('mov','rax, r12'), ('neg','rax')],
    }[width]
    hit, miss = ('jo','jno') if width == 176 else ('je','jne')
    assert ops(test,move) == ([ret[0]]+pred+[(hit,hex(ep))] if rebuilt
                              else pred+[(miss,hex(move))]+ret)
    branches = [i for i in ins if i.address < wake and i.mnemonic.startswith('j')]
    assert [i.mnemonic for i in branches] == ['jne','je','jne','jne','jne','je']
    abort = next(i.address for i in ins if i.address > ep and i.mnemonic == 'call')
    assert [int(i.op_str,16) for i in branches] == [
        closed,abort,80 if width == 64 else 64,272 if width == 64 else 224,success,success]
    assert raw[wake-3:wake] == b'\xff\x50\x08'
    # Diagnostic prefix comparison only. Every branch target was checked above.
    prefix = [(i.mnemonic if i in branches else i.bytes.hex()) for i in ins if i.address < wake]
    return prefix,raw[closed:test],raw[move:]


def verify(row, src, refs, report=False):
    pc = row['start']
    width, find, drop, end = base['cases'][pc][:4]
    assert im.exact_fde(pc) == (pc,end)
    native = im.read(pc,end-pc)
    assert native.hex() == row['target']
    assert len(src) == len(native)+(3 if width == 64 else 0)
    n, s = bytearray(native), bytearray(src)
    calls = [i for i in base['calls'](native) if i.bytes != b'\xff\x50\x08']
    copy = base['copy']
    dest = ([copy,copy,find,copy,copy,copy] if width == 176 else [find])
    dest += [drop,base['abort'],drop,base['resume'],base['panic']]
    for call,r,prev,to in zip(calls,refs,row['relocations'],dest,strict=True):
        a,b = call.address+call.size-4,r['offset']
        assert all(r[k] == prev[k] for k in ('symbol','kind','addend'))
        assert r['addend'] == -4 and r['kind'] in (4,9)
        op = b'\xe8' if r['kind']==4 else b'\xff\x15'
        assert n[a-len(op):a] == s[b-len(op):b] == op
        assert base['displacement'](pc,native,a) == to
        assert s[b:b+4] == bytes(4)
        n[a:a+4] = bytes(4)
        if report:
            print('operand',a,b,hex(to),r['kind'],r['symbol'])
    left,right = layout[width]
    assert split(n,left,False,width) == split(s,right,True,width)
    if report:
        x,y = left[3],right[3]
        oldsrc = bytes.fromhex(row['source'])
        assert oldsrc[x:x+25] != s[y:y+25]
        print('FDE',hex(pc),hex(end),'STT_FUNC',len(src),'raw',sum(a==b for a,b in zip(native,src)))
        print('target',native.hex())
        print('object',src.hex())
        print('old rejection',oldsrc[x:x+30].hex())
        print('rejection through FDE end after call operand checks',x,y,len(n)-x)
        if len(n)==len(s):
            print('differing offsets after target call normalization',
                  [i for i,(a,b) in enumerate(zip(n,s)) if a!=b])


units = [(obj.data[sec],base['fields'](obj.rela(sec)))
         for name,obj,sec,_ in lib['symbols'](Path(sys.argv[1]))
         if '11send_status' in name]
assert len(units)==3
for row in old:
    size = row['end']-row['start']
    (src,refs), = [u for u in units if len(u[0]) == (528 if size==525 else size)]
    verify(row,src,refs,True)
    width = base['cases'][row['start']][0]
    wake,closed,test,move,ep = layout[width][1]
    for off in (wake-1,closed,test+1,move-2,move+4,refs[-1]['offset'],len(src)-1,None):
        corrupt = bytearray(src)
        if off is None:
            corrupt.pop()
        else:
            corrupt[off] ^= 1
        try:
            verify(row,corrupt,refs)
        except AssertionError:
            print('rejected',off if off is not None else 'truncated')
        else:
            raise RuntimeError('accepted mutation')
