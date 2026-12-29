"""MIT. Compare live rows to sorted lists, using target branch directions."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from struct import pack

here = Path(__file__).resolve().parent
base = run_path(str(here.parent/'address-index/replay.py'))
r = base['verify']([(0x3c193d0,0x3c1a24b),(0x455c290,0x455c503),
    (0x4556ea0,0x4557162),(0x4579e10,0x457a106),(0x45479a0,0x4547aca)],[
    (0x3c19772,0x3c197af),(0x3c198e4,0x3c19985),(0x3c19cdc,0x3c19d80),
    (0x3c19f12,0x3c19ffb),(0x3c1a0c4,0x3c1a1a6),(0x45479d6,0x45479e2)],{
    0x3c197a3:'imul rax, rax, 0x68',0x3c197ab:'add r13, 0x18',
    0x3c198ec:'call 0x455c290',0x3c198f6:'jne 0x3c19c05',
    0x3c19932:'add r13, 0x18',0x3c19942:'mov eax, dword ptr [r13 + 0x10]',
    0x3c19954:'movd xmm3, dword ptr [r15 + 0x10]',0x3c19962:'pand xmm1, xmm3',
    0x3c1996a:'cmp eax, 0xffff',0x3c1996f:'je 0x3c19bf9',
    0x3c1997a:'mov word ptr [rbp], 0xa7',0x3c19cdf:'call 0x4556ea0',
    0x3c19d56:'not r8',0x3c19d5c:'cmp r8, r9',0x3c19d5f:'jae 0x3c1a148',
    0x3c1a15e:'mov qword ptr [r14 + 0x128], rcx',0x3c1a168:'call 0x4579e10',
    0x3c1a170:'mov qword ptr [r14 + 0x130], rbx',0x3c19f48:'call 0x3cc9c90',
    0x3c19ff4:'call 0x45479a0',0x45479e0:'jae 0x4547a2d',
    0x3c1a104:'mov qword ptr [r13], r12',0x3c1a108:'mov qword ptr [r13 + 8], r14',
    0x3c1a110:'mov qword ptr [r13 + 0x48], rbx',0x3c1a114:'mov qword ptr [r13 + 0x40], 0',
    0x3c1a11c:'mov word ptr [rbp], 0x1a2'})
out=base['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
lines=iter(out.splitlines())
for n in range(1,65):
    cap=max(4,1<<(n-1).bit_length())
    for i in range(n):
        left,right,strings=[],[],{}
        for j in range(n):
            u=bytes([7])*19+bytes([j])
            c=f'k{j:02}' if j else ''
            key,val=1000+256*j,1128+256*j
            if j==i:
                c=[c,'é'*50,'a',f'k{i//2:02}a'][i%4]
                key,val=30000,30200
            c=c.encode()
            if c:
                strings[key]=strings[val]=c
            else:
                key=val=1
            def descriptor(ptr):
                return pack('<3Q',len(c),ptr,len(c))
            tail=pack('<QQ',0,2**64-1-i) if j==i else bytes([171])*8+pack('<Q',5)
            left.append(u+bytes(4)+descriptor(val)+bytes([171])*40+tail)
            right.append((c,descriptor(key)+u+bytes(4),j))
        right.sort()
        pos=next(k for k,row in enumerate(right) if row[2]==i)
        head=(-1+int(i*2<n)-int(pos*2<n))%cap
        header=pack('<8Q',cap,16,cap-1,n,cap,24,head,n)
        expected=header+b''.join(left)+b''.join(x[1] for x in right)
        expected+=b''.join(pack('<Q',k)+v for k,v in sorted(strings.items()))
        actual=bytes.fromhex(next(lines))
        assert actual==expected,(n,i,actual[:64].hex(),header.hex())
assert next(lines,None) is None
print('paired updates 2080/2080 owner rejections 2079/2079 alias errors 2080/2080',sha256(out.encode()).hexdigest())
