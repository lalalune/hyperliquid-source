"""Trace the pair helper called only by the iterator's exceptional suffix."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import runpy
import struct

parent = Path(__file__).resolve().parents[1]
with redirect_stdout(io.StringIO()) as log:
    it = runpy.run_path(str(parent/'iterator-drop/check.py'))
assert log.getvalue() == (parent/'iterator-drop/raw.log').read_text(encoding="utf-8")
t, ctx = it['t'], it['ctx']
print(log.getvalue().splitlines()[0], 'iterator replayed')
source = it['prior']
body = (source['base']/'bodies.bin').read_bytes()[445:505]
for caller, field, s in it['cases']:
    r = source['records'][s]
    assert r['source_offset']==445 and t.sha256(body).hexdigest()==r['source_body_sha256']
    raw,c = t.decode(s,60)
    masks = r['relocations']
    assert [(m['offset'],m['width']) for m in masks]==[(k,4) for k in (8,27,42,50,56)]
    result = t.compare(body,raw,masks)
    print(r['symbol'],r['source_body_sha256'],masks,result)
    assert result['relocation_qualified'] and result['raw_equal_bytes']==46
    assert result['equal_non_relocation_bytes']==40
    a = t.fde[s]['lsda']
    table = ctx['decode_lsda'](ctx['gcc'],a,ctx['va'])
    print('LSDA',hex(a),table)
    assert table['header']['lpstart_encoding']==255
    assert ctx['route'](table,7)==(31,0)
    assert ctx['route'](table,26)==(0,0)
    assert ctx['route'](table,41)==(54,1)
    outer = ctx['decode_lsda'](ctx['gcc'],t.fde[caller]['lsda'],ctx['va'])
    assert ctx['route'](outer,156)==(198,1)
    for k in (7,26,41):
        assert c[k].mnemonic==('jmp' if k==26 else 'call')
        assert c[k].operands[0].imm==field
    assert c[4].op_str=='rbx, rdi'
    assert c[12].mnemonic==c[34].mnemonic=='add'
    assert c[12].op_str==c[34].op_str=='rbx, 0x20'
    assert c[16].op_str==c[38].op_str=='rdi, rbx'
    assert c[31].op_str=='r14, rax' and c[46].op_str=='rdi, r14'
    assert c[49].operands[0].imm==0x63f0a50
    slot = s+60+c[54].disp
    assert slot==0x64df4c0 and t.slots[slot]==(8,0x1680cab)
    print('iterator',hex(caller+156),'pair',hex(s),'field',hex(field),'slot',hex(slot))
    other, = [dest for _,dest,_ in it['cases'] if dest!=field]
    bad = bytearray(raw)
    struct.pack_into('<i',bad,42,other-(s+46))
    edge, = t.md.disasm(bytes(bad[41:46]),s+41)
    assert edge.operands[0].imm==other and t.compare(body,bytes(bad),masks)['relocation_qualified']
    print('masked +41 redirects to sibling field',hex(other))
    for k in (26,37):
        bad = bytearray(raw)
        bad[k] = 0xe8 if k==26 else 0x40
        assert not t.compare(body,bytes(bad),masks)['relocation_qualified']
        print('rejected',k,hex(bad[k]))
