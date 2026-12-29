"""MIT. Decode the selected vacant-entry stores, compare Rust records."""
from runpy import run_path
from pathlib import Path
from hashlib import sha256
import subprocess as sp

here = Path(__file__).resolve().parent
base = run_path(str(here.parent/'address-index/replay.py'))
rel = sp.check_output(['readelf','-rW',base['elf']],text=True)
for slot, name in [('64e6a38','3c193d0'),('64df508','memcpy@'),('64df480','6355830')]:
    line = next(x for x in rel.splitlines() if x.startswith('000000000'+slot+' '))
    assert name in line
    print(line.rstrip())
r = base['verify']([(0x285c730,0x285c7dd),(0x3c193d0,0x3c1a24b),(0x3cc9c90,0x3cca3a2)],
    [(0x285c76e,0x285c777),(0x3c193e1,0x3c193fa),(0x3c19489,0x3c19499),
     (0x3c1962e,0x3c19772),(0x3cc9f38,0x3cc9f73),(0x3c19985,0x3c19b82),
     (0x3c1a11c,0x3c1a122)],{
    0x285c76e:'xor r9d, r9d',0x3c193e1:'mov rbx, r9',0x3c193e4:'mov r12, r8',
    0x3c19491:'mov qword ptr [rsp + 0x98], rbx',0x3c1963a:'mov rbx, qword ptr [rsp + 0x98]',
    0x3c19682:'je 0x3c196ac',0x3c196ac:'mov r14d, 1',0x3c196ec:'call 0x3cc9c90',
    0x3cc9f50:'lea rax, [rsi + 8]',0x3cc9f58:'mov qword ptr [rax + 0x10], rcx',
    0x3cc9f60:'movups xmmword ptr [rax], xmm0',0x3c1973e:'je 0x3c19985',
    0x3c19759:'mov r13, rbx',0x3c19988:'mov r14d, 1',0x3c199a9:'xorps xmm0, xmm0',
    0x3c199c0:'mov qword ptr [rsp + 0x1b0], 4',0x3c199e5:'je 0x3c19a5d',
    0x3c19aed:'lea rdx, [rsp + 0x20]',0x3c19af8:'call 0x4548960',
    0x3c19b19:'jne 0x3c19b82',0x3c19b60:'lea rdx, [rsp + 0xa0]',
    0x3c19b6e:'call 0x45479a0',0x3c19b77:'jb 0x3c1a11c',
    0x3c1a11c:'mov word ptr [rbp], 0x1a2'})
for va,slot in [(0x285c771,0x64e6a38),(0x3c19687,0x64df480),(0x3c196a4,0x64df508),
                (0x3c19747,0x64df480),(0x3c19767,0x64df508)]:
    assert va+r[va].size+r[va].operands[0].mem.disp == slot

def record(n,quota):
    # Map only initialized stack cells and user bytes. Follow the MOV
    # widths and offsets in the selected straight-line packing blocks.
    stack = bytearray(512)
    user = bytes(range(n,n+20))
    stack[0x170:0x184] = user
    regs = {'r12':n,'r14':0x12345678 if n else 1,'r13':quota,'xmm0':0}
    def moves(start,end):
        while start < end:
            ins = r[start]
            assert ins.mnemonic in ('mov','movaps','movups')
            dest,src = ins.operands
            if src.type == 3:
                data = {'rsp':stack,'rbx':user}[ins.reg_name(src.mem.base)]
                v = int.from_bytes(data[src.mem.disp:src.mem.disp+src.size],'little')
            else:
                v = regs[ins.reg_name(src.reg)] if src.type == 1 else src.imm
            if dest.type == 1:
                regs[ins.reg_name(dest.reg)] = v
            else:
                assert ins.reg_name(dest.mem.base)=='rsp'
                off = dest.mem.disp
                stack[off:off+dest.size] = v.to_bytes(dest.size,'little')
            start += ins.size
        assert start == end
    moves(0x3c196c7,0x3c196df)
    stack[0xf8:0x110] = stack[0xa0:0xb8]
    regs['r14'] = 0xfedcba98 if n else 1
    moves(0x3c19991,0x3c199a9)
    moves(0x3c199ac,0x3c199dc)
    moves(0x3c19a6d,0x3c19aed)
    moves(0x3c19b2b,0x3c19b60)
    return (stack[32:136]+stack[160:208]).hex()

out = base['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
assert out.splitlines() == [record(n,q) for n in range(101)
                            for q in (0,1,2**64-1,0x0102030405060708)]
print('paired records matched',len(out.splitlines()),sha256(out.encode()).hexdigest())
