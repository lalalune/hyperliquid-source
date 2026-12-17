"""Static dataflow for #115's successful epoll record path, no target execution."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'write-arbitration'))
from check import body, rel, md

ins = body(0x5ceed20, 0x5ceeff9)
call = ins[0x5ceedfc]
slot = call.address + call.size + call.disp
row, = [r for r in rel if r.startswith(f'{slot:016x} ')]
assert 'epoll_wait@GLIBC_2.3.2' in row
print(row)
for pc, i in ins.items():
    print(hex(pc), i.bytes.hex(), (i.mnemonic+' '+i.op_str).strip())
for pc, op in {
    0x5ceee34:'lea rdx, [r15 + r15*2]',
    0x5ceee38:'mov rdi, qword ptr [rcx + rdx*4 + 4]',
    0x5ceee40:'je 0x5ceee24', 0x5ceee42:'cmp rdi, 1', 0x5ceee46:'je 0x5ceee20',
    0x5ceee20:'mov byte ptr [rbx + 0x1c], 1',
    0x5ceee4c:'mov eax, dword ptr [rax]', 0x5ceee52:'setne cl',
    0x5ceee5b:'cmove rdx, rcx', 0x5ceee61:'jne 0x5ceee80',
    0x5ceee65:'not esi', 0x5ceee71:'cmovne rcx, rdx',
    0x5ceee77:'jne 0x5ceeeea', 0x5ceee7c:'je 0x5ceee87',
    0x5ceeeec:'jne 0x5ceee87', 0x5ceee9b:'or rsi, rcx',
    0x5ceeecf:'call 0x5cfd1d0'
}.items():
    i = ins[pc]
    assert i.mnemonic+' '+i.op_str == op, (hex(pc),i.op_str)

rows = [list(map(int,l.split('eptrace ')[1].split())) for l in
        (here/'tests.log').read_text().splitlines() if 'eptrace ' in l]
assert len(rows)==256 and len({r[0] for r in rows})==128
wake = body(0x5cfd1d0,0x5cfd5dd)[0x5cfd258]
print(hex(wake.address),wake.bytes.hex(),wake.mnemonic,wake.op_str)

def score(code):
    def imm(pc):
        return code[pc].operands[-1].imm
    def expected(eax):
        rcx = int(bool(eax & imm(0x5ceee50)))
        rdx = rcx + (code[0x5ceee55].disp if eax & imm(0x5ceee59) else 0)
        if eax & imm(0x5ceee5f):
            rcx = rdx | imm(0x5ceee80)
            add8 = True
        else:
            rcx = rdx if ~eax & imm(0x5ceee6b) else rdx + code[0x5ceee67].disp
            if eax & imm(0x5ceee75):
                add8 = eax & imm(0x5ceeeea)
            else:
                add8 = eax == imm(0x5ceee79)
        if add8:
            rcx |= imm(0x5ceee87)
        edx = (eax * code[0x5ceee8b].operands[1].mem.scale) & imm(0x5ceee92)
        esi = edx + (eax & imm(0x5ceee95)) * code[0x5ceee98].operands[1].mem.scale
        event = esi | rcx
        ready = int(bool(event & wake.operands[1].imm))
        return [code[0x5ceeeb0].disp | event, ready, ready]
    return sum(expected(r[0])==r[1:] for r in rows)

print('matches',score(ins),len(rows))
assert score(ins)==len(rows)
for pc in (0x5ceee50,0x5ceee59,0x5ceee5f,0x5ceee6b,0x5ceee75,0x5ceee79,
           0x5ceeeea,0x5ceee80,0x5ceee87,0x5ceee92,0x5ceee95):
    i=ins[pc]
    raw=bytearray(i.bytes)
    raw[i.imm_offset] ^= 32 if pc==0x5ceee92 else 1
    count=score({**ins,pc:next(md.disasm(raw,pc))})
    print('mutated',hex(pc),raw.hex(),'matches',count)
    assert count<len(rows)
