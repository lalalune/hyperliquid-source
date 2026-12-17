"""Static xrefs and differential checks of registration traces. No ELF execution."""
import json
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'write-arbitration'))
from check import body, data, md, rel

ins = {}
for a,b,start,end in [
        (0x5ab5be0,0x5ab6cdc,0x5ab6883,0x5ab6912),
        (0x5ce94c0,0x5ce95b7,0x5ce9516,0x5ce959b),
        (0x5cf2d30,0x5cf2fef,0x5cf2d85,0x5cf2f15),
        (0x5cead40,0x5ceae75,0x5cead40,0x5ceae75),
        (0x5c84210,0x5c842d6,0x5c84210,0x5c842bd),
        (0x5a52490,0x5a52518,0x5a52490,0x5a524ea),
        (0x5a47700,0x5a4778d,0x5a47719,0x5a47755)]:
    for pc,i in body(a,b).items():
        if start<=pc<end:
            ins[pc]=i
            print(hex(pc),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
for pc,symbol in [(0x5ab689a,'5ce94c0'),(0x5ce953e,'5cf2d30'),
                  (0x5ce9595,'5cf2d30'),(0x5a5249c,'5ceafd0')]:
    i=ins[pc]
    slot=pc+i.size+i.disp
    row,=[r for r in rel if r.startswith(f'{slot:016x} ')]
    assert row.split()[-2:]==['R_X86_64_RELATIVE',symbol]
    print(row)
for pc,op in {
        0x5ab6887:'jne 0x5ab68d6',0x5cf2d99:'je 0x5cf2ef4',
        0x5cf2da9:'lea r12, [r14 + 0x10]',0x5cf2dbd:'cmp rax, 2',
        0x5cf2dc1:'jne 0x5cf2e5b',0x5cf2e06:'mov qword ptr [r14 + 0x10], r13',
        0x5cf2e3b:'mov rsi, qword ptr [r14 + 0x60]',
        0x5cf2e3f:'mov edx, dword ptr [r14 + 0x68]',
        0x5cf2e46:'call 0x5cead40',0x5ceadb8:'call 0x5c84210',
        0x5cead76:'jb 0x5cead89',0x5cead7b:'jo 0x5ceae5c',
        0x5ceae3e:'jmp 0x5cea7c0',0x5c84247:'je 0x5c84293',
        0x5ab690d:'call 0x5a52490',0x5a47750:'call 0x5a52490',
        0x5a52494:'cmp dword ptr [rdi], 2',0x5a52497:'je 0x5a524e2'}.items():
    i=ins[pc]
    assert i.mnemonic+' '+i.op_str==op,(hex(pc),i.op_str)
    if i.mnemonic in ('je','jne','jb','jo'):
        raw=bytearray(i.bytes)
        raw[int(raw[0]==15)] ^= 1
        changed=next(md.disasm(raw,pc))
        assert changed.mnemonic!=i.mnemonic
        print('reject inversion',hex(pc),changed.mnemonic)
i=ins[0x5c842ac]
addr=i.address+i.size+i.disp
assert data[addr:addr+16]==(1).to_bytes(16,'little')
print('negative delta tag xor',hex(addr),data[addr:addr+16].hex())

lines=(here/'tests.log').read_text().splitlines()
def compare(code):
    def imm(pc):
        return code[pc].operands[-1].imm
    results=[]
    for line in lines:
        if 'tick ' not in line:
            continue
        s,n,base,fraction,actual=map(int,line.split('tick ')[1].split())
        if n>=imm(0x5cead70):
            s+=1
            n=(n+imm(0x5cead81))%2**32
        else:
            n+=imm(0x5cead89)
        negative=(s,n)<(base,fraction)
        elapsed=s-base-(n<fraction)
        part=(n-fraction)%1_000_000_000
        value=elapsed*imm(0x5ceade7)+((part*imm(0x5ceadf3))>>imm(0x5ceadfa))
        cap=imm(0x5ceae19)%2**64
        expected=0 if negative else min(value,cap)
        results.append(expected==actual)
    return sum(results),len(results)

print('ticks',compare(ins))
assert compare(ins)==(24,24)
for pc in (0x5cead89,0x5ceadfa,0x5ceae19):
    i=ins[pc]
    raw=bytearray(i.bytes)
    raw[i.imm_offset]^=1
    result=compare({**ins,pc:next(md.disasm(raw,pc))})
    assert result[0]<result[1]
    print('mutated immediate',hex(pc),result)
events=[]
for line in lines:
    if 'events ' in line:
        count,cancel,trace=line.split('events ')[1].split(' ',2)
        polls=int(count)
        expected=['register']*bool(polls)+['poll']*polls+['handle']+['entry']*bool(polls)
        assert json.loads(trace)==expected
        events.append((polls,cancel))
assert events==[(0,'false'),(2,'false'),(1,'true')]*2
print('ownership',events)
