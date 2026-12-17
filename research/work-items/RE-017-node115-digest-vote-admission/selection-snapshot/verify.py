"""RE-009. Pin saved predicate, insertion destinations and owned image construction."""
from pathlib import Path
import runpy
import subprocess as sp

folder = Path(__file__).resolve().parent
api = runpy.run_path(str(folder.parent/'flat-support-replacement'/'verify.py'))
data = bytearray(api['inputs']())
frames = sp.check_output(['readelf','-wf',api['binary']],text=True)
for a,b in [(0x2421c00,0x2421d95),(0x2423760,0x24238f7),(0x28a9db0,0x28aa04e),
            (0x24ea0d0,0x24ea441),(0x24f49f0,0x24f4d8b),
            (0x245deb0,0x245e3c3),(0x2467470,0x2467986)]:
    bounds = f'pc={a:016x}..{b:016x}'
    assert bounds in frames
    print(bounds)
    for i in api['span'](data,a,b,False):
        if i.mnemonic=='call' or i.address in (0x2421c2d,0x2423791,0x24237aa,0x24ea0e5,0x24f4b0e):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)

def check(verbose):
    expected = {
        0x2f21:'mov qword ptr [rsp + 0x150], r9',
        0x40a4:'cmp byte ptr [rbx + 0x20], 0',0x40a8:'je 0x28b4115',
        0x40c5:'call 0x28a9db0',0x40ca:'mov ebp, eax',
        0x40f2:'lea rsi, [r14 + 0x20]',0x40f6:'lea rdi, [rsp + 0xa0]',
        0x4106:'mov rcx, qword ptr [rsp + 0x150]',0x410e:'call 0x2dc0820',
        0x4113:'jmp 0x28b4162',0x4115:'mov bpl, 1',
        0x4142:'lea rdi, [rsp + 0xa0]',0x414a:'mov rsi, r14',
        0x4155:'mov rcx, qword ptr [rsp + 0x150]',0x415d:'call 0x2dc0df0',
        0x4162:'test bpl, bpl',0x4165:'jne 0x28b3070',
        0x4186:'call 0x28a9db0',0x418b:'test al, al',0x418d:'je 0x28b3070',
        0x4193:'mov byte ptr [rbx + 0x20], 0',
        0x41e2:'call 0x245deb0',0x41f7:'call 0x24ea0d0',
        0x429f:'call 0x2467470',0x42b5:'call 0x24f49f0',
        0x43ad:'lea rsi, [rsp + 0x318]',0x43f2:'mov qword ptr [rsp + 0x310], rbx',
        0x4411:'mov qword ptr [rsp + 0x330], rax',0x4448:'movdqu xmmword ptr [rsi + 0x38], xmm0',
        0x44b3:'jmp 0x28b307a',0x461d:'movups xmm0, xmmword ptr [rsp + 0x310]',
        0x4649:'movups xmmword ptr [rax], xmm0'}
    ins = {}
    for a,b in [(0x2f10,0x2fc8),(0x3070,0x30d4),(0x3f4d,0x44b8),(0x45fd,0x464c)]:
        for i in api['span'](data,0x28b0000+a,0x28b0000+b,verbose):
            ins[i.address-0x28b0000] = i.mnemonic+' '+i.op_str
    for addr,op in expected.items():
        assert ins[addr]==op,(hex(addr),ins[addr],op)

check(True)
for va in [0x28b40a8,0x28b410f,0x28b4114,0x28b415e,0x28b4165,0x28b4187,
           0x28b418d,0x28b41f8,0x28b42b6,0x28b43f6,0x28b4415,0x28b44b4]:
    data[va-4096] ^= 1
    try:
        check(False)
    except AssertionError:
        print('rejected',hex(va))
    else:
        raise ValueError(hex(va))
    data[va-4096] ^= 1
