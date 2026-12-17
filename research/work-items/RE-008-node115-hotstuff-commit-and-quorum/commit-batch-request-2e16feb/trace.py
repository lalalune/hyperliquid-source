"""Validate the caller operands against the pinned ELF, including miss cleanup."""
import runpy
from pathlib import Path

assert __debug__
r = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                       'RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-exclusion/trace.py'))
edges = {
    0x2e15d74: ('mov','qword ptr [rsp + 0x1a8], r12'),
    0x2e15d88: ('lea','rdi, [rsp + 0x3c0]'),
    0x2e15d98: ('call','0x57e8d40'),
    0x2e15e63: ('mov','r14, qword ptr [r12 + 0x10]'),
    0x2e15e87: ('mov','rax, qword ptr [r12 + 8]'),
    0x2e15ed3: ('je','0x2e1605e'),
    0x2e15f16: ('shl','r14, 5'),
    0x2e15f69: ('add','r15, 0x20'),
    0x2e15f72: ('je','0x2e160ad'),
    0x2e15fbc: ('lea','rsi, [rsp + 0x1a0]'),
    0x2e15fc4: ('call','0x2e1f740'),
    0x2e15fc9: ('test','rax, rax'),
    0x2e15fcc: ('je','0x2e16f57'),
    0x2e163f8: ('movaps','xmmword ptr [rsp + 0x3c0], xmm0'),
    0x2e165da: ('mov','r14, qword ptr [rbx + 0x10]'),
    0x2e16608: ('jbe','0x2e15eab'),
    0x2e16fd5: ('lea','rcx, [rsp + 0x3c0]'),
    0x2e16fe5: ('mov','r8d, 1'),
    0x2e16feb: ('call','0x2e20050'),
    0x2e16ff8: ('jne','0x2e19046'),
    0x2e1702d: ('mov','bl, 1'),
    0x2e19053: ('xor','ebx, ebx'),
    0x2e190ef: ('jne','0x2e15aa8'),
    0x2e15adf: ('add','rax, 7'),
}
r['record']([(0x2e157c0,0x2e197f5),(0x2e1f740,0x2e1f9a5),(0x2e20050,0x2e20afe)],
            [(0x2e15ccc,0x2e15d9d),(0x2e15e38,0x2e15f30),(0x2e15f69,0x2e15fd2),
             (0x2e163b6,0x2e16400),(0x2e1659e,0x2e1660e),(0x2e16f57,0x2e17045),
             (0x2e19046,0x2e190fa),(0x2e15aa8,0x2e15b3d)],
            edges, [(a,-1) for a in edges])
