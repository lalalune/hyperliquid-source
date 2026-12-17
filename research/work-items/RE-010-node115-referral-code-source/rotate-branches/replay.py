"""MIT. Internal underflow through threshold::modify."""
from pathlib import Path
from runpy import run_path

here = Path(__file__).resolve().parent
a = run_path(str(here.parent/'rotate/replay.py'),
             init_globals={'extra_sizes':[121,244,327,(311,301)]})
base = a['base']
r = base['verify'](a['bounds'],[(0x35a2cb7,0x35a2e0c),(0x35a31b6,0x35a31ea),
    (0x35275e6,0x3527636),(0x3527680,0x35276ab),
    (0x3529381,0x35293d7),(0x3529490,0x35294a4)],{
    0x35a2cc1:'jmp 0x35a2cee',0x35a2cf4:'mov rbx, qword ptr [rbx]',
    0x35a2d07:'movzx ebp, word ptr [rcx + 0x1ec]',0x35a2d16:'je 0x35a2da0',
    0x35a2d1c:'mov r15, qword ptr [rbx + rbp*8 + 0x1e8]',
    0x35a2d6b:'inc edx',0x35a2d6d:'cmp edx, 0xc',0x35a2d70:'jae 0x35a31b6',
    0x35a2db0:'mov r8, qword ptr [rbx + 0x1f8]',
    0x35a2dff:'inc r9',0x35a2e02:'cmp r9, 0xc',0x35a2e06:'jae 0x35a31d0',
    0x35a31b6:'mov esi, 5',0x35a31bb:'sub rsi, rax',0x35a31c6:'call 0x35273b0',
    0x35a31d0:'mov esi, 5',0x35a31d5:'sub rsi, rax',0x35a31e0:'call 0x3529160',
    0x3527688:'mov qword ptr [rsi], r15',0x352768d:'mov word ptr [rsi + 0x1ec], cx',
    0x35293c9:'mov qword ptr [rax], r13',0x35293d0:'mov word ptr [rax + 0x1ec], cx',
    0x3529498:'mov qword ptr [rsi], r15',0x352949d:'mov word ptr [rsi + 0x1ec], cx'})
for pc,slot in [(0x3527614,0x64df568),(0x3527630,0x64df508),
                (0x352939a,0x64df508),(0x35293bb,0x64df568)]:
    ins = r[pc]
    assert pc+ins.size+ins.operands[-1].mem.disp == slot
