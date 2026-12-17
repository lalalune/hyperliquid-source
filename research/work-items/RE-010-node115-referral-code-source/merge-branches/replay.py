"""MIT. Branch assembly and contraction via the live modification caller."""
from pathlib import Path
from runpy import run_path
here = Path(__file__).resolve().parent
a = run_path(str(here.parent/'rotate/replay.py'),
             init_globals={'extra_sizes':[120,121,127,242,327,407]})
base = a['base']
r = base['verify']([(0x35a2640,0x35a325d),(0x3712e80,0x3712f7b)],
    [(0x35a2cd0,0x35a2d00),(0x35a2d6d,0x35a2d9c),(0x35a2e02,0x35a31a0),
     (0x3712e80,0x3712f09)],{
    0x35a2ce4:'cmp ax, 4',0x35a2ce8:'ja 0x35a2c63',0x35a2cfa:'je 0x35a318c',
    0x35a2d8d:'mov qword ptr [rsp + 0x10], rcx',0x35a2d97:'jmp 0x35a2e27',
    0x35a2e15:'mov qword ptr [rsp + 0x10], r8',0x35a2e1a:'mov r15, rcx',
    0x35a2e39:'mov word ptr [r15 + 0x1ee], r9w',
    0x35a2e96:'movups xmmword ptr [r15 + rax*8 + 8], xmm0',
    0x35a2f34:'movups xmmword ptr [r15 + rax*4 + 0x110], xmm0',
    0x35a2f82:'add rdi, 0x1f8',0x35a2f8d:'add rsi, 0x200',
    0x35a2fcf:'mov word ptr [rdx + 0x1ec], r13w',0x35a304a:'dec word ptr [rbx + 0x1ee]',
    0x35a3074:'inc rdx',0x35a308a:'lea rax, [r15 + 0x1f0]',
    0x35a309f:'lea rsi, [rax + 0x1f0]',0x35a30a6:'shl edx, 3',
    0x35a30dc:'mov qword ptr [rsi], r15',0x35a30df:'mov word ptr [rsi + 0x1ec], dx',
    0x35a30f4:'mov esi, 0x250',0x35a318f:'jne 0x35a2c63',
    0x35a319d:'mov byte ptr [rax], 1',0x3712ea0:'call 0x35b8dd0',
    0x3712ecc:'cmp byte ptr [rsp + 0xf], 1',0x3712ed1:'jne 0x3712f09',
    0x3712ee4:'mov rdx, qword ptr [rdi + 0x1f0]',0x3712eeb:'mov qword ptr [rax], rdx',
    0x3712eee:'dec rcx',0x3712ef1:'mov qword ptr [rax + 8], rcx',
    0x3712ef5:'mov qword ptr [rdx], 0',0x3712efc:'mov esi, 0x250'})
for pc,slot in [(0x35a2cd7,0x64df4a0),(0x35a2ed2,0x64df508),(0x35a2f20,0x64df568),
                (0x35a2f74,0x64df508),(0x35a2f99,0x64df568),(0x35a30a9,0x64df508),
                (0x3712f03,0x64df4a0)]:
    ins = r[pc]
    assert pc+ins.size+ins.operands[-1].mem.disp == slot
# Trace the empty-root flag across both wrapper paths. RDX is argument three.
flag = base['verify']([(0x35b8dd0,0x35b90b6),(0x35a2640,0x35a325d),
                       (0x3712e80,0x3712f7b)],
    [(0x3712e91,0x3712ea5),(0x35b8dd0,0x35b8ef8),(0x35b9002,0x35b9022),
     (0x35a2640,0x35a266b),(0x35a3195,0x35a31a0)],{
    0x3712e91:'mov byte ptr [rsp + 0xf], 0',0x3712e9b:'lea rdx, [rsp + 0xf]',
    0x35b8de9:'je 0x35b9002',0x35b8ef3:'call 0x35a2640',0x35b901d:'call 0x35a2640',
    0x35a2651:'mov qword ptr [rsp + 0xd0], rdx',0x35a3195:'mov rax, qword ptr [rsp + 0xd0]'})
for pc, ins in flag.items():
    if 0x35b8dd0 <= pc < 0x35b9022:
        assert not {'rdx','edx','dx','dl','dh'} & {ins.reg_name(x) for x in ins.regs_access()[1]}
        assert ins.mnemonic != 'call' or pc in (0x35b8ef3,0x35b901d)
