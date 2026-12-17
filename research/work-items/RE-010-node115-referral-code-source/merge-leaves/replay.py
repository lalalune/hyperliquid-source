"""MIT. Verify the leaf merge and caller-level live snapshots."""
from pathlib import Path
from runpy import run_path

here = Path(__file__).resolve().parent
a = run_path(str(here.parent/'rotate/replay.py'), init_globals={'extra_sizes':[120,121,127,327]})
base = a['base']
for row in base['sp'].check_output(['readelf','-rW',base['elf']],text=True).splitlines():
    for addr,label in [('64df508','memcpy@'),('64df568','memmove@'),('64df4a0','635de30')]:
        if row.startswith('000000000'+addr+' '):
            assert label in row
            print(row.rstrip())
r = base['verify']([(0x35a2640,0x35a325d)],[(0x35a27b3,0x35a2a65),
    (0x35a2b4b,0x35a2b71),(0x35a2be9,0x35a2c0c),(0x35a2c4d,0x35a2c63)],{
    0x35a27be:'mov qword ptr [rsp + 8], r12',0x35a27c3:'mov r12, rcx',
    0x35a27f0:'inc rcx',0x35a2813:'mov word ptr [rax], cx',
    0x35a2834:'movups xmm0, xmmword ptr [rbx + rax*8 + 8]',
    0x35a287d:'movups xmmword ptr [r15 + rax*8 + 8], xmm0',
    0x35a2912:'movups xmmword ptr [r15 + rax*4 + 0x110], xmm0',
    0x35a2963:'add rdi, 0x1f8',0x35a296e:'add rsi, 0x200',
    0x35a29bd:'mov qword ptr [rsi], rbx',0x35a29c0:'mov word ptr [rsi + 0x1ec], r12w',
    0x35a2a3a:'dec word ptr [rbx + 0x1ee]',0x35a2a41:'mov esi, 0x1f0',
    0x35a2a5f:'jb 0x35a2b4b',0x35a2b4b:'mov rdi, qword ptr [rsp + 8]',
    0x35a2bf5:'xor r14d, r14d',0x35a2c06:'jbe 0x35a27d4',
    0x35a2c5d:'cmp ax, 4',0x35a2c61:'jbe 0x35a2cb7'})
for pc,slot in [(0x35a2863,0x64df568),(0x35a28b5,0x64df508),(0x35a28fb,0x64df568),
                (0x35a2955,0x64df508),(0x35a297a,0x64df568),(0x35a2b52,0x64df4a0)]:
    ins = r[pc]
    assert pc+ins.size+ins.operands[-1].mem.disp == slot
