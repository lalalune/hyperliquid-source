"""RE-008 retained QC storage and direct commit callers, ELF VAs."""
from pathlib import Path
import runpy
from capstone.x86 import X86_OP_MEM, X86_OP_REG

assert __debug__
r = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                       'RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-exclusion/trace.py'))
edges = {
    0x2e08761: ('mov','rbx, rsi'),
    0x2e08764: ('mov','r15, rdi'),
    0x2e08767: ('mov','r14, qword ptr [rsi + 0x30]'),
    0x2e08772: ('movups','xmm0, xmmword ptr [rsi + 0x48]'),
    0x2e08776: ('movups','xmm1, xmmword ptr [rsi + 0x58]'),
    0x2e0878c: ('call','0x2e1fe30'),
    0x2e0879b: ('cmp','r14, qword ptr [r15 + 0x750]'),
    0x2e087a2: ('jbe','0x2e0880a'),
    0x2e087a9: ('lea','r14, [r15 + 0x720]'),
    0x2e0881e: ('call','0x2e19920'),
    0x2e088f6: ('mov','rax, qword ptr [rbx + 0x60]'),
    0x2e088fa: ('mov','qword ptr [r14 + 0x60], rax'),
    0x2e088fe: ('movups','xmm0, xmmword ptr [rbx + 0x50]'),
    0x2e08902: ('movups','xmmword ptr [r14 + 0x50], xmm0'),
    0x2e08907: ('movups','xmm0, xmmword ptr [rbx + 0x40]'),
    0x2e0890b: ('movups','xmmword ptr [r14 + 0x40], xmm0'),
    0x2e08947: ('call','0x2e19920'),
    0x2e098fc: ('mov','qword ptr [rsp], rsi'),
    0x2e0b60e: ('mov','rdi, qword ptr [rsp]'),
    0x2e0b612: ('call','0x2e157c0'),
    0x2e0ddab: ('mov','rdi, qword ptr [rsp]'),
    0x2e0ddaf: ('call','0x2e157c0'),
    0x2e1ab9b: ('mov','rdi, r15'),
    0x2e1ab9e: ('call','0x2e157c0'),
    0x2e15808: ('movups','xmm0, xmmword ptr [rdi + 0x768]'),
    0x2e1580f: ('movups','xmm1, xmmword ptr [rdi + 0x778]'),
    0x2e1584d: ('je','0x2e1662a'),
}
r['record']([(0x2e08750,0x2e089f4),(0x2e098e0,0x2e11140),(0x2e1a120,0x2e1b59f),
             (0x2e157c0,0x2e197f5)],
            [(0x2e08750,0x2e0894e),(0x2e098e0,0x2e09908),(0x2e0b606,0x2e0b61c),
             (0x2e0dd97,0x2e0ddb9),(0x2e1a139,0x2e1a147),(0x2e1a29f,0x2e1a2a4),
             (0x2e1aab1,0x2e1aab6),(0x2e1ab87,0x2e1abb5),(0x2e157c0,0x2e1585a)],
            edges, [(a, 0 if a in (0x2e098fc,0x2e0b60e,0x2e0ddab) else -1) for a in edges])

# Track byte origins across mixed vector/scalar moves, without running the ELF.
decoder = r['decoder']
decoder.detail = True
def instructions(start, end):
    off = start - r['va'] + r['offset']
    return decoder.disasm(r['data'][off:off+end-start], start)

base = next(instructions(0x2e087a9,0x2e087b0)).operands[1].mem.disp
registers, state = {}, {}
for ins in instructions(0x2e088f6,0x2e08932):
    dest, src = ins.operands
    assert ins.mnemonic in ('mov','movups') and dest.size == src.size
    if dest.type == X86_OP_REG:
        assert src.type == X86_OP_MEM and ins.reg_name(src.mem.base) == 'rbx'
        registers[dest.reg] = list(range(src.mem.disp,src.mem.disp+src.size))
    else:
        assert dest.type == X86_OP_MEM and ins.reg_name(dest.mem.base) == 'r14'
        for n, origin in enumerate(registers[src.reg]):
            state[base+dest.mem.disp+n] = origin
assert len(state) == 104 and all(state[base+n] == n for n in range(104))
key = []
for ins in instructions(0x2e15808,0x2e15816):
    src = ins.operands[1]
    key.extend(state[src.mem.disp+n] for n in range(src.size))
assert key == list(range(0x48,0x68))
print('retained bytes 104/104, commit digest origins', bytes(key).hex())
