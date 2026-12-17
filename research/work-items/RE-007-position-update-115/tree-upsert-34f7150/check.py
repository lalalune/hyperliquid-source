from struct import pack, pack_into, unpack_from
import sys, subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"tree-search-3cd2883"))
from trace import decode, propagate

code={}
for start,end in [(0x3cd286e,0x3cd295d),(0x3cd9435,0x3cd9450),
                  (0x3cd94e6,0x3cd9528),(0x3cd9579,0x3cd957f),
                  (0x34f7161,0x34f727c),(0x34f752d,0x34f753d),
                  (0x3708f6c,0x3708f83)]:
    code.update(decode(start,end))
inputs=bytearray()
expected=bytearray()
stats=dict(insert=0,shift=0,replace=0,internal=0)
def case(image,key):
    row=bytes(range(128,192))
    inputs.extend(pack("<Q",key)+image+row)
    mem=image+bytearray(1024)
    mem[4800:4864]=row
    # Place the entry at synthetic caller RSP+8.
    propagate(code,0x3cd286e,0x3cd2943,mem,r15=0,r14=key,rbx=4104)
    tag,base=unpack_from("<QQ",mem,4104)
    if tag:
        stats["replace"]+=1
        stats["internal"]+=unpack_from("<Q",mem,4120)[0]
        propagate(code,0x3cd9435,0x3cd957f,mem,rsp=4096,r14=4800,rbx=4900)
    else:
        assert base==8
        leaf,level,slot=unpack_from("<3Q",mem,4128)
        assert leaf and not level
        stats["insert"]+=1
        stats["shift"]+=slot<unpack_from("<H",mem,leaf+0x322)[0]
        # 0x3708ec8 passes the three-word descriptor, key and row.
        propagate(code,0x34f7161,0x34f7c46,mem,rsi=4128,rdx=key,rcx=4800,
                  rsp=4300,rdi=4500)
        triple=unpack_from("<3Q",mem,4500)
        assert triple==(leaf,0,slot)
        propagate(code,0x3708f6c,0x3708f83,mem,r12=base,r14=4112,rbx=4600,
                  rax=leaf,rdx=0,rcx=slot)
        propagate(code,0x3cd9579,0x3cd957f,mem,rbx=4900)
    expected.extend(mem[:4096]+mem[4900:4964])

for depth in (0,1):
    for n in range(12):
        for count in (n+depth*7,2**64-1):
            image=bytearray((i*37+i//64)%256 for i in range(4096))
            pack_into("<QQQ",image,8,1024,depth,count)
            p=1024
            if depth:
                pack_into("<H",image,p+0x322,1)
                pack_into("<Q",image,p+0x2c8,100)
                pack_into("<QQ",image,p+0x328,3072,2048)
                p=2048
                case(image,100)
            pack_into("<H",image,p+0x322,n)
            for j in range(n):
                pack_into("<Q",image,p+0x2c8+8*j,102+2*j)
            for j in range(2*n+1):
                if n<11 or j%2:
                    case(image,101+j)
out=subprocess.check_output([sys.argv[1]],input=inputs)
assert len(out)==len(expected)
if out!=expected:
    i=next(i for i,(x,y) in enumerate(zip(out,expected)) if x!=y)
    raise AssertionError((i//4160,i%4160,out[i],expected[i]))
print("cases",len(out)//4160,"bytes",len(out),stats)
