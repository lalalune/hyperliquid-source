"""Static #115 wrapper and iterator checks. Run from the repository root."""
import ast
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

d = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as previous:
    data = runpy.run_path(str(d.parent / 'withdrawal-tree-descent/replay.py'))
lines = previous.getvalue().splitlines()
print(*lines[:14], sep='\n')
print(*[line for line in lines if 'mutations rejected' in line], sep='\n')
code, cs, image = (data[k] for k in ('code','cs','image'))
old = data['data']
bounds = [(0x39061a0,0x390654a),(0x393b100,0x393b805),(0x393cba0,0x393d320)]
old['records']('-wf', *(f'pc={a:016x}..{b:016x}' for a,b in bounds))
old['records']('-Wr','00000000064df4a0  ')
for a,b in bounds:
    for i in cs.disasm(image[a-4096:b-4096],a):
        assert i.address == a
        code[a] = i
        print(hex(a),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
        a += i.size
    assert a == b

checks = {
    0x368a26b:'test byte ptr [rsp + 0x50], 1',0x368a28f:'lea rcx, [rsp + 0x58]',
    0x368a2bd:'call 0x35be980',0x368a2ce:'shl rax, 6',0x368a414:'call 0x37c6450',
    0x368a439:'call 0x3935fe0',0x368a453:'je 0x368a492',0x368a4aa:'call 0x393cba0',
    0x3689bd6:'test byte ptr [rsp + 0xe0], 1',0x3689c02:'lea r15, [rsp + 0xe1]',
    0x3689c54:'lea rsi, [rax + 0x2c0]',0x3689c99:'mov edx, 0x20',
    0x3689ca1:'call r14',0x3689cb1:'add rbp, 0x40',
    0x3689cfd:'mov rax, qword ptr [rax + r13*8 + 0x430]',
    0x3689e4d:'call 0x37c9b00',0x3689e72:'call 0x3935fe0',0x3689ed6:'call 0x393b100',
    0x393cbbb:'call 0x39061a0',0x393cc08:'call 0x39061a0',0x393cc20:'shl rcx, 6',
    0x393cc42:'mov r14d, 0x488',0x393cbdf:'mov r14d, 0x328',
    0x393ce69:'imul rsi, rax, 0x68',0x393ce72:'mov rax, qword ptr [rbx + 0x20]',
    0x393d28c:'shl rax, 3',0x393d290:'lea rsi, [rax + rax*8]',
    0x393b11b:'call 0x39061a0',0x393b168:'call 0x39061a0',0x393b180:'shl rcx, 6',
    0x393b1a2:'mov r14d, 0x170',0x393b13f:'mov r14d, 0x10',
    0x393b3c9:'shl rsi, 5',0x393b3d2:'cmp qword ptr [rbx + 0x20], r12',
    0x393b3d6:'jne 0x393b15e',0x39061ae:'mov rax, qword ptr [rsi + 0x40]',
    0x39061b5:'je 0x3906249',0x3906203:'add rcx, 0x438',
    0x3906274:'mov rax, qword ptr [r14 + 0x420]',0x3906280:'mov r12d, 0x430',
    0x390629a:'mov esi, 0x490',0x39062a5:'call rbx',
    0x3906300:'mov rdi, qword ptr [rdi + 0x430]',0x39063a0:'mov r15, qword ptr [rdi + 0x420]',
    0x39063b4:'movzx r14d, word ptr [rdi + 0x428]',0x39063ca:'call rbx',
    0x39063d2:'cmp r14w, word ptr [r15 + 0x42a]',0x39063da:'jae 0x39063a0',
    0x3906441:'mov qword ptr [r13], r15',0x3906449:'mov qword ptr [r13 + 0x10], r14',
}
for va, expected in checks.items():
    old['check'](va,expected)
for va in [0x39062cc,0x3906526,0x393b138,0x393cbd8]:
    assert va+code[va].size+code[va].disp == 0x64df4a0
print(len(checks),'additional instruction mutations rejected')

# Forward handle cursor independent of Rust's recursive traversal.
def expected(side):
    ptr,index = 4,0
    for key in range(1,72):
        while index == (1 if ptr == 1 else 5):
            yield ptr, 0x430 if ptr >= 4 else 0x490
            if ptr >= 4:
                ptr,index = 2+(ptr-4)//6,(ptr-4)%6
            else:
                ptr,index = 1,ptr-2
        yield 100+key, key*(104 if side=='At80' else 32)
        if side=='At80':
            yield 200+key,144
        index += 1
        if ptr == 1:
            ptr,index = 2+index,0
        if ptr < 4:
            ptr,index = 4+6*(ptr-2)+index,0
    assert (ptr,index) == (15,5)
    yield from [(15,1072),(3,1168),(1,1168)]

for profile in [[],['--release']]:
    out = subprocess.check_output(['cargo','+1.95.0','test','--offline','--locked',
        '--manifest-path','src/bridge/Cargo.toml',*profile,'--','--test-threads=1','--nocapture'],text=True)
    print(profile)
    for line in out.splitlines():
        if 'drain At' in line:
            print(line)
        elif 'test result:' in line:
            print(line.split('; finished')[0])
    for side in ['At80','AtB8']:
        marker = 'drain '+side+' '
        assert out.count(marker)==1
        result = ast.literal_eval(out.split(marker)[1].splitlines()[0])
        assert result == list(expected(side))
        print(side,len(result),'ordered calls equal')
