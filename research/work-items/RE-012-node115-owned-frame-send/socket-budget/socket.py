"""Offline differential projection of the send helper, valid live socket."""
from pathlib import Path
import sys
import struct
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'write-arbitration'))
from check import body, data, rel, md

ins={}
for a,b in [(0x5ab5be0,0x5ab6cdc),(0x5cdfc90,0x5cdfe4b),
            (0x5cf22f0,0x5cf24a2),(0x5cdf1b0,0x5cdf270)]:
    for pc,i in body(a,b).items():
        if a==0x5ab5be0 and not 0x5ab67d0<=pc<0x5ab6851:
            continue
        ins[pc]=i
        print(hex(pc),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
for pc,to in [(0x5cdfcc1,'5cf22f0'),(0x5cdfd08,'5cf22f0'),
              (0x5cf2468,'5cf3b90'),(0x5cdfd3e,'send@GLIBC_2.2.5'),
              (0x5cdfd4a,'__errno_location@GLIBC_2.2.5')]:
    i=ins[pc]
    slot=pc+i.size+i.disp
    row,=[r for r in rel if r.startswith(f'{slot:016x} ')]
    assert to in row.split()
    print(row)
for pc,op in {
 0x5ab67ec:'call 0x5cdfc90',0x5ab6837:'jne 0x5ab67d0',
 0x5cdfd5e:'call 0x5cdf1b0',0x5cdfd57:'or r15, 2',0x5cdfd39:'mov ecx, 0x4000',
 0x5cdfd9c:'jne 0x5cdfd80',0x5cdfdf8:'jne 0x5cdfde0',
 0x5cdfdc3:'mov rax, qword ptr [rcx + 0x90]',0x5cdfd6b:'mov rax, qword ptr [rbp + 0x90]',
 0x5cf2372:'je 0x5cf2461',0x5cf2378:'dec eax',0x5cf239c:'call 0x5cfd010',
 0x5cf23a6:'cmp al, 2',0x5cf23aa:'mov byte ptr [rbx + 9], 3',
 0x5cf23fd:'mov byte ptr [rbx + 9], 2',0x5cf2434:'mov byte ptr fs:[r15 + 0x45], r12b',
 0x5cf245b:'mov byte ptr [rbx + 9], 0',0x5cf246e:'mov byte ptr [rbx + 9], 3',
 0x5cf248f:'call 0x5cf1d10',0x5cdf1ce:'dec edi',0x5cdf1d3:'ja 0x5cdf25b'
}.items():
    i=ins[pc]
    assert i.mnemonic+' '+i.op_str==op,(hex(pc),i.op_str)
def table(pc,n):
    i=ins[pc]
    base=pc+i.size+i.disp
    raw=data[base:base+4*n]
    print('rodata',hex(base),raw.hex())
    return [base+d for d in struct.unpack(f'<{n}i',raw)]
assert table(0x5cdf1b5,4)[2]==0x5cdf1ca
targets=table(0x5cdf1d9,1+ins[0x5cdf1d0].operands[-1].imm)+[0x5cdf25b]
def retry(code,errno):
    i=code[targets[errno-1]]
    assert i.mnemonic in ('mov','xor')
    value=0 if i.mnemonic=='xor' else i.operands[-1].imm
    return value==code[0x5cdfd63].operands[-1].imm
print('retry errno',[e for e in range(1,124) if retry(ins,e)])

lines=(here/'tests.log').read_text().splitlines()
def rows(key):
    return [list(map(int,l.split(key)[1].split())) for l in lines if key in l]
errors=rows('errno_case ')
sends=rows('socket ')
assert len(errors)==246 and len({e for e,n in errors})==123
assert len(sends)==144 and len({tuple(r[:3]) for r in sends})==72

def score(code):
    def imm(pc):
        return code[pc].operands[-1].imm
    def match(n,g,bits,actual,route,wakes,registered):
        old=(1<<64)-1
        again=n<0 and retry(code,-n)
        short=0<n<6
        expected=old
        if short or again:
            test,mask,xor,shift=((0x5cdfd88,0x5cdfd72,0x5cdfd76,0x5cdfd82) if again else
                                (0x5cdfde8,0x5cdfdca,0x5cdfdce,0x5cdfde2))
            equal=((old>>imm(shift))&255)==g
            if equal==(code[test].mnemonic=='jne'):
                expected=(old&0xffffffff)&((bits&imm(mask))^imm(xor))
        # With one unit, a retry or short-write continuation yields
        # before polling lower readiness and polls the overridden timer.
        pending=short or again
        result=1 if pending else 2 if n==0 else min(n,0)
        return (expected,result,int(pending),int(pending))==(actual,route,wakes,registered)
    return (sum(match(*r) for r in sends),sum(n==1+retry(code,e) for e,n in errors))
print('matches send, errno',score(ins))
assert score(ins)==(144,246)
for pc in [0x5cdfd88,0x5cdfde8,0x5cdfd72,0x5cdfd76,0x5cdfdca,0x5cdfdce,0x5cdfd63,0x5cdf243]:
    i=ins[pc]
    raw=bytearray(i.bytes)
    raw[int(raw[0]==15) if i.mnemonic=='jne' else i.imm_offset]^=1
    changed=next(md.disasm(raw,pc))
    result=score({**ins,pc:changed})
    print('mutated',hex(pc),changed.mnemonic,changed.op_str,result)
    assert result!=(144,246)
