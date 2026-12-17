"""Static check of the staged chain's terminal edges."""
from pathlib import Path
import runpy

assert __debug__
r = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                       'RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-exclusion/trace.py'))
print(next(x for x in r['relocs'].splitlines() if x.startswith('00000000064e0b20 ') and x.endswith('1560a40')))
edges = {
    0x2e157d1: ('lea','rax, [rdi + 0x380]'),
    0x2e15e53: ('jbe','0x2e16ca9'),
    0x2e163e8: ('movups','xmm0, xmmword ptr [rcx + 0x48]'),
    0x2e163ec: ('movups','xmm1, xmmword ptr [rcx + 0x58]'),
    0x2e163f0: ('movaps','xmmword ptr [rsp + 0x3d0], xmm1'),
    0x2e163f8: ('movaps','xmmword ptr [rsp + 0x3c0], xmm0'),
    0x2e16434: ('je','0x2e19018'),
    0x2e16466: ('je','0x2e18562'),
    0x2e164fe: ('jb','0x2e18562'),
    0x2e16525: ('jne','0x2e18562'),
    0x2e16536: ('jae','0x2e18562'),
    0x2e1659e: ('cmp','rax, rcx'),
    0x2e165a1: ('jbe','0x2e1902b'),
    0x2e16608: ('jbe','0x2e15eab'),
    0x2e18578: ('lea','rcx, [rsp + 0x3c0]'),
    0x2e18585: ('mov','r8d, 2'),
    0x2e1858b: ('call','0x2e20050'),
    0x2e1859c: ('jne','0x2e190fa'),
    0x2e1901d: ('mov','rax, qword ptr [rcx + 0x388]'),
    0x2e19024: ('mov','rcx, qword ptr [rcx + 0x380]'),
    0x2e1903d: ('cmp','rax, rcx'),
    0x2e19040: ('je','0x2e16cbe'),
    0x2e16cdd: ('mov','qword ptr [rax], rcx'),
    0x2e190ef: ('jne','0x2e15aa8'),
    0x2e190f5: ('jmp','0x2e1663a'),
}
r['record']([(0x2e157c0,0x2e197f5),(0x1560a40,0x1560aab)],
            [(0x2e157d1,0x2e157dd),(0x2e15e38,0x2e15e59),(0x2e15eab,0x2e15ebb),
             (0x2e16383,0x2e1660e),(0x2e16ca9,0x2e16ce0),(0x2e18562,0x2e185e7),
             (0x2e19018,0x2e19120),(0x1560a40,0x1560a59),(0x2e15aa8,0x2e15b3d)],
            edges, [(a,-1) for a in edges])
