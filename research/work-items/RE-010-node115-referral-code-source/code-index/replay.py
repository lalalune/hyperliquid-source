"""MIT. #115 String deque split and normal registration reply differential."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from collections import Counter

here=Path(__file__).resolve().parent
base=here.parent/'address-index/replay.py'
assert sha256(base.read_bytes()).hexdigest()=='b7a08ab4d656cf428f85226736272836ed33eeb9cbaef58e70cdad0c23793d77'
a=run_path(str(base))
body=(0x4556ea0,0x4557162)
r=a['verify']([body,(0x3cc9c90,0x3cca3a2),(0x3c193d0,0x3c1a24b)],
    [body,(0x3cc9e56,0x3cc9e88),(0x3cc9f38,0x3cc9f73),(0x3cca044,0x3cca05f),
     (0x3c1961a,0x3c19707)],{
    0x4556eae:'mov rax, qword ptr [rdi + 0x18]',0x4556ebe:'mov r12, qword ptr [rdi + 0x10]',
    0x4556ed7:'jbe 0x4556f72',0x4556edd:'mov rbp, qword ptr [rdi + 8]',
    0x4556ee1:'mov rdi, qword ptr [rbp + 8]',0x4556ee5:'mov r14, qword ptr [rbp + 0x10]',
    0x4556ef9:'sub r13, rcx',0x4556f01:'cmovae r14, rcx',0x4556f22:'cmove rax, r13',
    0x4556f38:'je 0x455714d',0x4556f45:'jne 0x4557076',0x4556f78:'lea rbp, [r12 + r12*2]',
    0x4556f7c:'shl rbp, 4',0x4557009:'cmovne rbp, rax',0x4557059:'cmovne r14, rax',
    0x4557146:'setne r13b',0x455714a:'add r15, r12',0x455714d:'mov rax, r13',0x4557150:'mov rdx, r15',
    0x3cc9e6f:'call 0x4556ea0',0x3cc9f41:'cmp rax, 1',0x3cc9f45:'jne 0x3cca044',
    0x3cc9f63:'mov qword ptr [rsi], r13',0x3cca059:'inc r13',0x3cca05c:'mov qword ptr [rax], r13',
    0x3c1961a:'cmp rbx, 0xf4240',0x3c19621:'jae 0x3c1962e',0x3c19623:'mov word ptr [rbp], 0xa9',
    0x3c19665:'call 0x3ccb770',0x3c19672:'je 0x3c1967f',0x3c19674:'mov word ptr [rbp], 0xa8',
    0x3c196b6:'add rsi, 0x118',0x3c196ec:'call 0x3cc9c90',0x3c196f1:'lea rax, [r13 + 1]',
    0x3c196fa:'jne 0x3c19707',0x3c196fc:'mov word ptr [rbp], 0xa7'})
def imm(va):
    return r[va].operands[-1].imm

stride=(1+r[0x4556f78].operands[-1].mem.scale)<<imm(0x4556f7c)
ptr,size=[r[x].operands[-1].mem.disp for x in (0x4556ee1,0x4556ee5)]
keys=[k.encode() for k in ['', 'A','a','a\0','a\0b','aa','b','z','é','汉','🙂']]
expected=[]
counts=Counter()
for head in range(13):
    for n in range(len(keys)+1):
        buf=bytearray([255])*13*stride
        for i,key in enumerate(keys[:n]):
            off=(head+i)%13*stride
            buf[off+8:off+16]=i.to_bytes(8,'little')
            buf[off+16:off+24]=len(key).to_bytes(8,'little')
        def read(i):
            def word(field):
                start=i*stride+field
                return int.from_bytes(buf[start:start+8],'little')
            return keys[word(ptr)][:word(size)]
        first=list(map(read,range(head,min(13,head+n))))
        second=list(map(read,range(max(0,head+n-13))))
        for query in keys+[b'\0',b'a\0a','éa'.encode(),'🦀'.encode()]:
            pos=a['position'](first,second,query)
            expected.append(pos)
            for volume in (999999,1000000):
                for user in (41,42):
                    if volume<imm(0x3c1961a):
                        error=imm(0x3c19623)
                    elif user==42:
                        error=imm(0x3c19674)
                    elif pos.startswith('Occupied'):
                        error=imm(0x3c196fc)
                    else:
                        error=0
                    counts[error]+=1
                    expected.append(f'{15 if error else 14} {error}')
result=a['common']['run_probe']((here/'probe.rs').read_text()).splitlines()
assert len(result)==len(expected)
for i,(actual,want) in enumerate(zip(result,expected)):
    assert actual==want,(i,actual,want)
print('positions',len(result)//5,'replies',sum(counts.values()),dict(counts))
print('matched lines sha256',sha256(('\n'.join(result)+'\n').encode()).hexdigest())
