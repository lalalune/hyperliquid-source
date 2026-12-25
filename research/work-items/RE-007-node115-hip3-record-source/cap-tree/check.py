"""Validate the split-column cursor and both qword consumers."""
import runpy
from pathlib import Path

base = Path(__file__).parents[1]
s = runpy.run_path(str(base/'metadata-dispatch/check.py'))
image, ends = s['load']()
ins = {}
for a in (0x2ce9520,0x220ad20,0x2388170,0x227d5c0,0x22985f0,0x2293fe0):
    ins.update(s['body'](image,ends,a,ends[a]))
assert image.get(0x60c424,15)==b'asset_to_oi_cap'
assert ins[0x2ce953e].disp+0x2ce9545==0x60c424
for at,op in {
    0x2ce956f:'mov rax, qword ptr [rbx + 8]',
    0x2ce9580:'mov r9, qword ptr [rbx + 0x18]',
    0x2ce9584:'mov r8, qword ptr [rbx + 0x10]',
    0x2ce9627:'call 0x220ad20',0x220adb7:'call 0x25e7940',
    0x220aec3:'call 0x2388170',0x220aec8:'mov rcx, rdx',
    0x220aed6:'mov rdx, rax',0x220aed9:'call 0x227d5c0',
    0x2388171:'mov rax, qword ptr [rdi + 0x40]',
    0x2388178:'je 0x23881b3',0x238817a:'dec rax',
    0x23881e0:'mov rax, qword ptr [rax + 0xc0]',
    0x2388253:'movzx edx, word ptr [rax + 0xba]',
    0x2388270:'mov rdx, qword ptr [rax]',
    0x238827f:'movzx ecx, word ptr [rax + 0xb8]',
    0x2388289:'cmp cx, word ptr [rdx + 0xba]',
    0x2388297:'lea rax, [rdx + rcx*8]',0x238829b:'add rax, 0xc8',
    0x23882d2:'lea rsi, [rcx + 1]',0x2388331:'lea rax, [rdx + rcx*8]',
    0x2388335:'add rax, 8',0x2388339:'lea rdx, [rdx + rcx*8 + 0x60]',
    0x227d644:'call 0x25e7940',0x227d689:'call 0x22985f0',
    0x227d6a2:'call 0x2293fe0',0x22986bf:'mov rdx, qword ptr [rdx]',
    0x22986c8:'call 0x25e9c70',0x22940af:'mov rdx, qword ptr [rdx]',
    0x22940b8:'call 0x25e9c70',
}.items():
    assert ins[at].mnemonic+' '+ins[at].op_str==op, hex(at)
print('verified cursor and qword consumers')
