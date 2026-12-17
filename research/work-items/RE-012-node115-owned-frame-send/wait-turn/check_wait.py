"""Compare the wait adapter with the static ECX and errno paths."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'write-arbitration'))
from check import body, rel, md

code = body(0x5ceed20, 0x5ceeff9)
for pc, i in code.items():
    if pc <= 0x5ceee16 or 0x5ceef03 <= pc <= 0x5ceef36 or 0x5ceef72 <= pc <= 0x5ceefba:
        print(hex(pc), i.bytes.hex(), (i.mnemonic+' '+i.op_str).strip())
for pc, name in [(0x5ceedfc,'epoll_wait@'), (0x5ceef03,'__errno_location@')]:
    i = code[pc]
    slot = pc+i.size+i.disp
    row, = [r for r in rel if r.startswith(f'{slot:016x} ') and name in r]
    print(row)
for pc, target in [(0x5ceed7c,0x5ceedeb),(0x5ceed85,0x5ceed9e),
                   (0x5ceed8b,0x5ceef72),(0x5ceef77,0x5ceeda8),
                   (0x5ceee04,0x5ceef03),(0x5ceee10,0x5ceef29),
                   (0x5ceef1d,0x5ceef89),(0x5ceef24,0x5cee460)]:
    assert code[pc].operands[0].imm == target
log = (here/'tests.log').read_text().splitlines()
def rows(prefix):
    return [list(map(int,line.split(prefix)[1].split())) for line in log if prefix in line]
times, results = rows('waitms '), rows('waitret ')
assert len(times)==144 and len(results)==14
assert len({(s,n) for s,n,_ in times})==72
def compare(c):
    def imm(p):
        return c[p].operands[-1].imm
    def ecx(s,n):
        sentinel = imm(0x5ceed75)
        if n == sentinel:
            return imm(0x5ceed70)-(1<<32)
        if n < imm(0x5ceed7e):
            lo = n + c[0x5ceed9e].disp
        elif s == (imm(0x5ceed87) % (1<<64)):
            lo = imm(0x5ceef72)
        else:
            s += c[0x5ceed91].disp
            lo = n + c[0x5ceed95].disp
        if lo != imm(0x5ceeda8):
            n = lo
        total = s * imm(0x5ceedb6) + ((n * imm(0x5ceedbe)) >> imm(0x5ceedc5))
        if total >> 64:
            return imm(0x5ceede3)
        return total if total < imm(0x5ceedd0) else imm(0x5ceedd7)
    def outcome(e):
        if e:
            return [0 if e==imm(0x5ceef1a) else e,0,0]
        return [0,imm(0x5ceee20),c[0x5ceeeb0].disp+c[0x5ceee55].disp]
    return sum(ecx(s,n)==v for s,n,v in times)+sum(outcome(e)==r for e,*r in results)
total = len(times)+len(results)
print('matches',compare(code),total)
assert compare(code)==total
for pc, offset in [(0x5ceed75,-4),(0x5ceed9e,-4),(0x5ceedb6,-4),
                   (0x5ceedc5,-1),(0x5ceedd7,-4),(0x5ceede3,-4),(0x5ceef1a,-1)]:
    raw = bytearray(code[pc].bytes)
    raw[offset] ^= 1
    mutated, = md.disasm(bytes(raw),pc)
    score = compare({**code,pc:mutated})
    print('mutated',hex(pc),raw.hex(),'matches',score)
    assert score < total
