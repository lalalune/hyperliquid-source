"""RE-008 initial commit lookups and request handoff. Only read pinned ELF."""
from pathlib import Path
import runpy

assert __debug__
r = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                       'RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-exclusion/trace.py'))
edges = {
    0x2e15826: ('movdqu', 'xmm0, xmmword ptr [rdi + 0x768]'),
    0x2e1582e: ('movdqu', 'xmm1, xmmword ptr [rdi + 0x778]'),
    0x2e15845: ('xor', 'eax, 0xf'),
    0x2e1584d: ('je', '0x2e1662a'),
    0x2e15892: ('je', '0x2e159ed'),
    0x2e15940: ('jb', '0x2e159ed'),
    0x2e15968: ('call', '0x24c5ba0'),
    0x2e1596f: ('jne', '0x2e159ed'),
    0x2e1597d: ('jae', '0x2e159ed'),
    0x2e159f2: ('lea', 'rax, [rdx + 0x768]'),
    0x2e15a31: ('movups', 'xmmword ptr [rsp + 0x407], xmm2'),
    0x2e15a39: ('mov', 'qword ptr [rsp + 0x417], rsi'),
    0x2e15a41: ('mov', 'byte ptr [rsp + 0x41f], dl'),
    0x2e15a58: ('lea', 'rcx, [rsp + 0x400]'),
    0x2e15a65: ('xor', 'r8d, r8d'),
    0x2e15a68: ('call', '0x2e20050'),
    0x2e15a75: ('je', '0x2e1662a'),
    0x2e15adf: ('add', 'rax, 7'),
    0x2e15b0d: ('imul', 'rdi, rbx, 0x178'),
    0x2e15b31: ('mov', 'qword ptr [r14 + 0x3d0], rbx'),
    0x2e15b77: ('movups', 'xmm2, xmmword ptr [rax + 0x4f]'),
    0x2e15bb7: ('je', '0x2e1662a'),
    0x2e15c80: ('jb', '0x2e16c81'),
    0x2e15cb4: ('jne', '0x2e16c81'),
    0x2e15cc6: ('jae', '0x2e16c81'),
    0x2e16ca4: ('jmp', '0x2e15a1b'),
}
r['record']([(0x2e157c0,0x2e197f5),(0x2e20050,0x2e20afe)],
            [(0x2e157c0,0x2e15ccc),(0x2e16c81,0x2e16ca9),(0x2e2093b,0x2e20977)],
            edges, [(a,-1) for a in edges])

# Model the overlapping stores to rsp+400 from both miss branches.
for skip in (None, 0, 3, 7, 23, 31):
    lost = 0
    for bit in range(256):
        key = (1 << bit).to_bytes(32, 'little')
        buf = bytearray(32)
        for i, n in [(0,4),(3,4),(7,16),(23,8),(31,1)]:
            if skip != i:
                buf[i:i+n] = key[i:i+n]
        lost += buf != key
    print('omitted offset', skip, 'lost', lost, 'of 256')
    assert lost == {None:0,0:24,3:24,7:128,23:64,31:8}[skip]
