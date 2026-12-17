"""Compare Rust driver observations with producer operands in node #115."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'write-arbitration'))
from check import body, md

ins = {}
for start, end, low, high in [
    (0x5ceed20, 0x5ceeff9, 0x5ceee9e, 0x5ceeed4),
    (0x5cef000, 0x5cef186, 0x5cef07b, 0x5cef0bd),
    (0x5cfd1d0, 0x5cfd5dd, 0x5cfd1d0, 0x5cfd5dd),
]:
    for pc, i in body(start, end).items():
        if low <= pc < high:
            ins[pc] = i
            print(hex(pc), i.bytes.hex(), (i.mnemonic+' '+i.op_str).strip())

for pc, op in {
    0x5ceeec1:'or rdx, rsi', 0x5ceeec4:'or rdx, rcx',
    0x5ceeec7:'lock cmpxchg qword ptr [rdi + 0x10], rdx',
    0x5ceeecd:'jne 0x5ceeeb0', 0x5ceeecf:'call 0x5cfd1d0',
    0x5cef0a7:'lock or qword ptr [rdi + 0x90], r12',
    0x5cef0af:'sub rdi, -0x80', 0x5cef0b8:'call 0x5cfd1d0',
    0x5cfd1fb:'lock cmpxchg byte ptr [rdi + 0x18], cl',
    0x5cfd25c:'je 0x5cfd2c0', 0x5cfd25e:'movaps xmm0, xmmword ptr [r15 + 0x40]',
    0x5cfd268:'mov qword ptr [r15 + 0x40], 0',
    0x5cfd2f5:'je 0x5cfd45d', 0x5cfd461:'lock cmpxchg byte ptr [r12], cl',
    0x5cfd4b6:'call qword ptr [rax + 8]',
}.items():
    i = ins[pc]
    assert i.mnemonic+' '+i.op_str == op, (hex(pc),i.op_str)

rows = [list(map(int,l.split('notify ')[1].split())) for l in
        (here/'tests.log').read_text().splitlines() if 'notify ' in l]
assert len(rows)==910 and len({tuple(r[:2]) for r in rows})==455

def score(code):
    def imm(pc):
        return code[pc].operands[-1].imm
    def expected(old, event):
        if event==64:
            word = old | imm(0x5cef07b)
            event = imm(0x5cef0b3)
        else:
            ecx = (old + code[0x5ceeeb0].disp) & imm(0x5ceeebb)
            word = ecx | (old & imm(0x5ceeeb8)) | event
        taken = int(bool(event & imm(0x5cfd258)))
        return [word,taken,1-taken]
    return sum(expected(*r[:2])==r[2:] for r in rows)

print('matches',score(ins),len(rows))
assert score(ins)==len(rows)
for pc in [0x5ceeeb0,0x5ceeebb,0x5ceeeb8,0x5cef07b,0x5cef0b3,0x5cfd258]:
    i=ins[pc]
    raw=bytearray(i.bytes)
    offset=i.disp_offset if pc==0x5ceeeb0 else i.imm_offset
    raw[offset+(2 if pc in (0x5ceeeb0,0x5ceeebb) else 0)] ^= 10 if pc==0x5cef0b3 else 1
    count=score({**ins,pc:next(md.disasm(raw,pc))})
    print('mutated',hex(pc),raw.hex(),'matches',count)
    assert count<len(rows)
