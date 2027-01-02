"""A prefix can contain a complete return but omit every error edge."""
from contextlib import redirect_stdout
from hashlib import sha256
from pathlib import Path
import io
import json
import sys
import catalogue

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with redirect_stdout(io.StringIO()) as log:
    import links as t
if not (log.getvalue() == Path(t.__file__).with_name('links.log').read_text()):
    raise AssertionError()
print('node115',sha256(t.data).hexdigest())
r = json.loads(t.ev)['sources'][1793]
if not ('ScheduleCancelAction' in r['symbol'] and r['symbol'].endswith('visit_bytes')):
    raise AssertionError()
off = r['source_offset']
src = (t.src/'bodies.bin').read_bytes()[off:off+156]
if not (sha256(src).hexdigest() == r['source_body_sha256']):
    raise AssertionError()
print('RE-010',off,sha256(src).hexdigest(),r['refers'])
masks = r['relocations']
print(masks)
if not ([(m['offset'],m['width']) for m in masks] == [(k,4) for k in (57,74,87,110,144,152)]):
    raise AssertionError()
for s, caller, sibling in [(0x2888920,0x2024570,0x2888ab0),(0x445c310,0x3a7d0d0,0x445c3e0)]:
    if not (t.fde[caller]['end']==caller+1836):
        raise AssertionError()
    c = {i.address-caller:i for i in t.md.disasm(t.read('.text',caller,1836),caller)}
    for k, dest in [(0x4e6,sibling),(0x4f3,s)]:
        if not (c[k].mnemonic=='call' and c[k].operands[0].imm==dest):
            raise AssertionError()
        print(hex(c[k].address), c[k].bytes.hex(),hex(dest))
    if not (c[0x4eb].operands[0].imm==caller+0x4f8 and c[0x4f8].bytes.hex()=='4989c7'):
        raise AssertionError()
    raw,h = t.decode(s,156)
    result = t.compare(src,raw,masks)
    print(result)
    if not (result['relocation_qualified'] and result['equal_non_relocation_bytes']==132):
        raise AssertionError()
    if not (src[:52]==raw[:52] and h[51].mnemonic=='ret'):
        raise AssertionError()
    if not (h[13].op_str=='rdx, 4' and h[42].bytes.hex()=='31c0'):
        raise AssertionError()
    for j,k in enumerate((19,24,30,36)):
        op = h[k].operands
        if not (h[k].mnemonic=='cmp' and h[k].reg_name(op[0].mem.base)=='rsi'):
            raise AssertionError()
        if not (op[0].mem.disp==j and op[1].imm==b'time'[j]):
            raise AssertionError()
    for k in (17,22,28,34,40):
        if not (h[k].mnemonic=='jne' and h[k].operands[0].imm==s+52):
            raise AssertionError()
    v = {i.address-sibling:i for i in t.md.disasm(t.read('.text',sibling,34),sibling)}
    if not (t.rip(h[71],'rdx')==t.rip(v[17],'rdx')):
        raise AssertionError()
    if not (h[86].operands[0].imm==v[29].operands[0].imm):
        raise AssertionError()
    print('shared descriptor and helper',hex(t.rip(h[71],'rdx')),h[86].op_str)
    for k in (55,108,142):
        i=h[k]
        if not (i.mnemonic=='call' and i.bytes[:2]==b'\xff\x15'):
            raise AssertionError()
        slot=i.address+i.size+i.disp
        info,dest=t.slots[slot]
        print('slot',hex(slot),info,hex(dest),t.windows.get(dest,{}).get('label'))
        if not (info==8 and dest in t.fde):
            raise AssertionError()
        if not (dest == (0x141ca00 if k==55 else 0x635de30)):
            raise AssertionError()
        if not (r['refers'][{55:0,108:3,142:4}[k]][1] in t.windows[dest]['label']):
            raise AssertionError()
    plt=h[151].operands[0].imm
    if not (plt==0x63f0a50):
        raise AssertionError()
    jmp=next(t.md.disasm(t.read('.plt',plt,6),plt))
    slot=jmp.address+jmp.size+jmp.disp
    if not (jmp.mnemonic=='jmp' and slot==0x64ee178):
        raise AssertionError()
    sec=t.secs['.rela.plt']
    info,=[i for a,i,_ in t.struct.iter_unpack('<QQq',t.read('.rela.plt',sec['address'],sec['size'])) if a==slot]
    if not (info & 0xffffffff == 7):
        raise AssertionError()
    name=int.from_bytes(t.read('.dynsym',t.secs['.dynsym']['address']+24*(info>>32),4),'little')
    sym=t.read('.dynstr',t.secs['.dynstr']['address']+name,15)
    if not (sym==b'_Unwind_Resume\0'):
        raise AssertionError()
    print('PLT',hex(plt),jmp.bytes.hex(),hex(slot),hex(info),sym)
    if not (h[108].address+h[108].disp==h[142].address+h[142].disp):
        raise AssertionError()
    if not (h[98].mnemonic==h[135].mnemonic=='jle'):
        raise AssertionError()
    if not (h[98].operands[0].imm==s+44 and h[135].operands[0].imm==s+148):
        raise AssertionError()
    for at in (18,57):
        bad=bytearray(raw)
        bad[at]^=1
        ok=t.compare(src,bad,masks)['relocation_qualified']
        if not (ok==(at==57)):
            raise AssertionError()
        begin = 55 if ok else 17
        i=next(t.md.disasm(bytes(bad[begin:]),s+begin))
        if ok:
            if not (i.address+i.size+i.disp not in t.slots):
                raise AssertionError()
        else:
            if not (i.mnemonic=='jne' and i.operands[0].imm==s+51):
                raise AssertionError()
        print('flip',at,'qualified',ok,'changed destination',i.op_str)
    for delta,n,total in [(0,156,156),(0,52,52),(52,104,156)]:
        w=dict(target='node115',component='action-wire',start=s+delta,bytes=n,relocation_qualified=True)
        rows=catalogue.module_code(Path.cwd(),[{'id':'action-wire'}],{'windows':[w]})['action-wire']
        seen=sorted((a-s,b,m) for a,(b,m) in rows.items() if s<=a<s+156)
        print('probe',delta,n,seen)
        if not (sum(b for _,b,_ in seen)==total):
            raise AssertionError()
