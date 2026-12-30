"""Follow both caller cleanup edges across the map destructor boundary."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import json
import runpy
import struct

parent = Path(__file__).resolve().parents[1]
with redirect_stdout(io.StringIO()) as log:
    ctx = runpy.run_path(str(parent/'caller-landing/check.py'))
assert log.getvalue() == (parent/'caller-landing/raw.log').read_text(encoding="utf-8")
t = ctx['t']
print(log.getvalue().splitlines()[0], 'caller cleanup replayed')
base = Path('research/work-items/RE-002-node115-deps-wave-newtypes')
index = (base/'census.json').read_bytes()
assert t.sha256(index).hexdigest()=='ff4185a2c58e65bcba92013d95b76fc4e0e71fcd30403b4723ee0a2f937b1cf1'
records = {r['start']:r for r in json.loads(index)['records']}
src = (base/'bodies.bin').read_bytes()[22444:22444+74]
for caller,s,first,content in [(0x2024570,0x21dc080,0x2823920,0x21d8eb0),
                               (0x3a7d0d0,0x3b65110,0x3d62070,0x3b62630)]:
    r = records[s]
    assert r['source_offset']==22444 and r['codegen_units']==16
    assert t.sha256(src).hexdigest()==r['source_body_sha256']
    raw,c = t.decode(s,74)
    masks = r['relocations']
    assert [(m['offset'],m['width']) for m in masks]==[(k,4) for k in (12,40,56,64,70)]
    result = t.compare(src,raw,masks)
    print(r['symbol'],r['source_body_sha256'],masks,result)
    assert result['raw_equal_bytes']==55 and result['equal_non_relocation_bytes']==54
    assert result['relocation_qualified']
    for k,dest in [(11,first),(39,content),(55,content),(63,0x63f0a50)]:
        assert c[k].mnemonic==('jmp' if k==39 else 'call')
        assert c[k].operands[0].imm==dest
    slot = s+74+c[68].disp
    assert slot==0x64df4c0 and t.slots[slot]==(8,0x1680cab)
    for dest in [first,content,0x1680cab]:
        w=t.windows[dest]
        end=t.fde[dest]['end']
        assert end==w['end']
        assert t.sha256(t.read('.text',dest,end-dest)).hexdigest()==w['target_body_sha256']
        print('callee',hex(dest),hex(end),w['label'],w['target_body_sha256'])
    a=t.fde[s]['lsda']
    table=ctx['decode_lsda'](ctx['gcc'],a,ctx['va'])
    print('LSDA',hex(a),table)
    assert table['header']['lpstart_encoding']==255
    assert ctx['route'](table,11)==(44,0) and ctx['route'](table,55)==(68,1)
    assert c[7].op_str=='rdi, 0x20' and c[28].mnemonic=='ret'
    assert c[16].op_str==c[47].op_str=='byte ptr [rbx], 0x16'
    assert c[19].mnemonic=='jne' and c[19].operands[0].imm==s+29
    assert c[50].mnemonic=='je' and c[50].operands[0].imm==s+60
    assert c[29].op_str==c[52].op_str=='rdi, rbx'
    assert c[44].op_str=='r14, rax' and c[60].op_str=='rdi, r14'
    calls={i.address-caller:i for i in t.md.disasm(t.read('.text',caller,1836),caller)}
    assert calls[981].operands[0].imm==first and calls[1004].operands[0].imm==content
    assert calls[1817].operands[0].imm==s
    for k,i in calls.items():
        if 960<=k<=1004:
            print('caller',k,hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    bad=bytearray(raw)
    struct.pack_into('<i',bad,56,first-(s+60))
    edge,=t.md.disasm(bytes(bad[55:60]),s+55)
    assert edge.operands[0].imm==first!=content
    assert t.compare(src,bytes(bad),masks)['relocation_qualified']
    print('masked +55 redirects to valid FDE',hex(first),'instead of',hex(content))
    bad=bytearray(raw)
    bad[50]^=1
    assert not t.compare(src,bytes(bad),masks)['relocation_qualified']
    print('unmasked +50 JE -> JNE rejected')
    outer=ctx['decode_lsda'](ctx['gcc'],t.fde[caller]['lsda'],ctx['va'])
    assert ctx['route'](outer,981)==(1749,0)
    assert ctx['route'](outer,1770)==(1777,1)
    assert calls[962].op_str=='rdi, [rsp + 0xa0]'
    assert calls[986].op_str==calls[1752].op_str=='byte ptr [rsp + 0x80], 0x16'
    for k,end in [(994,1009),(1760,1822)]:
        assert calls[k].mnemonic=='je' and calls[k].operands[0].imm==caller+end
    assert calls[996].op_str==calls[1762].op_str=='rdi, [rsp + 0x80]'
    assert calls[1770].operands[0].imm==content
    assert caller+1783+calls[1777].disp==slot
    for k,i in calls.items():
        if 1749<=k<=1777:
            print('caller unwind',k,hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
