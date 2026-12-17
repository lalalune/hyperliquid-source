"""Static comparison of mode-one event selection in the send caller."""
from pathlib import Path
import sys
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'write-arbitration'))
from check import body, rel, md
ins={}
for a,b,lo,hi in [(0x5cdfc90,0x5cdfe4b,0x5cdfcbc,0x5cdfd0e),
                  (0x5cf22f0,0x5cf24a2,0x5cf238c,0x5cf23e1),
                  (0x5cfd010,0x5cfd1c8,0x5cfd010,0x5cfd1c8)]:
    for pc,i in body(a,b).items():
        if lo<=pc<hi:
            ins[pc]=i
            print(hex(pc),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
for pc in [0x5cdfcc1,0x5cdfd08]:
    i=ins[pc]
    slot=pc+i.size+i.disp
    row,=[r for r in rel if r.startswith(f'{slot:016x} ')]
    assert row.split()[-2:]==['R_X86_64_RELATIVE','5cf22f0']
    print(row)
for pc,op in {
 0x5cdfcbc:'mov ecx, 1',0x5cdfd03:'mov ecx, 1',
 0x5cf239c:'call 0x5cfd010',0x5cfd027:'mov rax, qword ptr [rsi + 0x10]',
 0x5cfd02b:'lea ecx, [r12 + r12*4]',0x5cfd042:'je 0x5cfd059',
 0x5cfd066:'lock cmpxchg byte ptr [r15 + 0x18], cl',
 0x5cfd0a6:'je 0x5cfd0ed',0x5cfd0a8:'call qword ptr [rax]',
 0x5cfd0b6:'call qword ptr [rbp + 0x18]',0x5cfd0ed:'mov rax, qword ptr [r15 + 0x10]',
 0x5cfd0fd:'js 0x5cfd124',0x5cfd107:'je 0x5cfd120',
 0x5cfd144:'lock cmpxchg byte ptr [rdi], cl'
}.items():
    i=ins[pc]
    assert i.mnemonic+' '+i.op_str==op,(hex(pc),i.op_str)

rows=[list(map(int,l.split('sample ')[1].split())) for l in (here/'tests.log').read_text().splitlines() if 'sample ' in l]
assert len(rows)==126 and len({tuple(r[:2]) for r in rows})==63
def score(code):
    def imm(pc):
        return code[pc].operands[-1].imm
    def expected(first,second):
        bits=first & (5*imm(0x5cdfcbc)+imm(0x5cfd02f))
        stop=first & (imm(0x5cfd036)&0xffffffff)
        if bits or stop:
            if stop:
                return [1,0,0,0]
            return [0,bits,(first>>imm(0x5cfd044))&255,0]
        if second & (1<<31):
            return [imm(0x5cfd124),0,0,1]
        bits=second & imm(0x5cfd101)
        if bits:
            return [0,bits,(second>>imm(0x5cfd134))&255,1]
        return [imm(0x5cfd120),0,0,1]
    return sum(expected(*r[:2])==r[2:] for r in rows)
print('matches',score(ins),len(rows))
assert score(ins)==126
for pc in (0x5cfd02f,0x5cfd036,0x5cfd044,0x5cfd101,0x5cfd124,0x5cfd134,0x5cfd120):
    i=ins[pc]
    raw=bytearray(i.bytes)
    raw[i.imm_offset]^=1
    count=score({**ins,pc:next(md.disasm(raw,pc))})
    print('mutated',hex(pc),'matches',count)
    assert count<126
