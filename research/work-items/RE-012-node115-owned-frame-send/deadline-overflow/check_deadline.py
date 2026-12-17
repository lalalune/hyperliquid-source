"""Compare Rust trace to the two target add sequences. Run from repo root."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'write-arbitration'))
from check import body, rel, data, md

ins = {}
for a,b,start,end in [(0x5ab5be0,0x5ab6cdc,0x5ab6498,0x5ab6565),
                      (0x5cf1ee0,0x5cf1fbb,0x5cf1ee0,0x5cf1fa2),
                      (0x5c842e0,0x5c843a9,0x5c842e0,0x5c84310)]:
    for pc,i in body(a,b).items():
        if start<=pc<end:
            ins[pc] = i
            print(hex(pc),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
for pc,symbol in [(0x5ab64a0,'15ed960'),(0x5ab655f,'5cf1ee0'),
                  (0x5ab64ff,'5cf2b50'),(0x5cf1f1d,'5cf2b50'),
                  (0x5c842ed,'clock_gettime@GLIBC_2.17')]:
    i = ins[pc]
    slot = pc+i.size+i.disp
    r, = [r for r in rel if r.startswith(f'{slot:016x} ')]
    assert i.mnemonic=='call' and symbol in r.split()
    print(r)
for pc in [0x5cf1f6e,0x5cf1f87]:
    i = ins[pc]
    va = pc+i.size+i.disp
    print(hex(va),data[va:va+ins[pc+14].operands[1].imm])
for pc,op in {0x5ab64b8:'call 0x5c842e0',0x5cf1ef0:'call 0x5c842e0',
              0x5ab64c3:'seto al',0x5ab64c9:'sets cl',0x5ab64cc:'xor cl, al',
              0x5ab64ce:'jne 0x5ab6558',0x5ab64e1:'jb 0x5ab64f8',
              0x5ab64e6:'jo 0x5ab6558',0x5cf1eff:'jo 0x5cf1f6e',
              0x5ab654d:'mov qword ptr [rsp + 0x70], 2',
              0x5cf1f5a:'mov qword ptr [rbx + 0x10], 2'}.items():
    i = ins[pc]
    assert i.mnemonic+' '+i.op_str==op
    if i.mnemonic.startswith('j'):
        raw = bytearray(i.bytes)
        raw[int(raw[0]==15)] ^= 1
        changed = next(md.disasm(raw,pc))
        assert changed.mnemonic != i.mnemonic
        print('reject',hex(pc),changed.mnemonic)

def compare(code):
    limit = code[0x5ab64da].operands[1].imm
    far = code[0x5cf1ef8].operands[1].imm
    sign = 1<<63
    rows = []
    for line in (here/'tests.log').read_text().splitlines():
        if 'vector ' not in line:
            continue
        s,n,d,e,out,rem,reads = map(int,line.split('vector ')[1].split())
        signed = d if d<sign else d-2*sign
        overflow = not -sign<=s+signed<sign
        fallback = overflow != (signed<0)
        t = s+signed+(n+e>=limit)
        expected = (13+far,17,2) if fallback or t>=sign else (t,(n+e)%limit,1)
        rows.append(expected==(out,rem,reads))
    return sum(rows),len(rows)

assert compare(ins)==(14,14)
print('Rust vs decoded add',compare(ins))
for pc in [0x5ab64da,0x5cf1ef8]:
    i = ins[pc]
    raw = bytearray(i.bytes)
    raw[i.imm_offset] ^= 1
    result = compare({**ins,pc:next(md.disasm(raw,pc))})
    assert result[0]<result[1]
    print('mutated immediate',hex(pc),result)
