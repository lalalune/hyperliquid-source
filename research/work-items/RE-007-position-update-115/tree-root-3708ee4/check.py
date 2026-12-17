from struct import pack, unpack_from
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"tree-search-3cd2883"))
from trace import decode, propagate

code = {}
for start, end in [(0x3cd286e,0x3cd295d),(0x3cd9435,0x3cd9450),
                   (0x3cd94e6,0x3cd9528),(0x3cd9579,0x3cd957f),
                   (0x3708e94,0x3708f83),(0x34f7161,0x34f727c),
                   (0x34f752d,0x34f753d)]:
    code.update(decode(start,end))
# Canonicalize the low word alias for the 0x3708f30 store.
assert code[0x3708f30][2][1] == ("si",2)
code[0x3708f30][2][1] = ("rsi",2)
inputs = bytearray()
expected = bytearray()
steps = 0

def series(keys, total):
    global steps
    header = pack("<4Q", 1, 0, 0xfeed, total)
    inputs.extend(header + bytes([len(keys)]))
    image = bytearray(header)
    for index, key in enumerate(keys):
        steps += 1
        row = pack("<I", index % 2) + bytes((index*13+i)%256 for i in range(60))
        inputs.extend(pack("<Q",key)+row)
        mem = image + bytearray(8192-len(image))
        mem[4800:4864] = row
        propagate(code,0x3cd286e,0x3cd2943,mem,r15=0,r14=key,rbx=4104,rcx=0)
        tag, base, field, leaf = unpack_from("<4Q",mem,4104)
        if tag:
            propagate(code,0x3cd9435,0x3cd957f,mem,rsp=4096,r14=4800,rbx=4900)
        else:
            assert (base,field)==(8,key)
            args = dict(rsi=4112,r14=4112,r15=4800,rbx=4600,rsp=4200)
            if not leaf:
                reg = propagate(code,0x3708e94,0x3708eec,mem,**args)
                assert reg["rdi"]==0x328 and len(image)==32
                reg["rax"]=len(image)
                del reg[None]
                image.extend(bytes(reg["rdi"]))
                propagate(code,0x3708ef2,0x3708f83,mem,**reg)
            else:
                propagate(code,0x34f7161,0x34f7c46,mem,rsi=4128,rdx=key,rcx=4800,
                          rsp=5504,rdi=4208,r8=4112)
                propagate(code,0x3708ecd,0x3708f83,mem,**args)
            propagate(code,0x3cd9579,0x3cd957f,mem,rbx=4900)
        image[:] = mem[:len(image)]
        expected.extend(image+mem[4900:4964])

if __name__=="__main__":
    for total in (0,2**64-1):
        for stride in range(1,11):
            keys = [(i*stride)%11 for i in range(11)]
            keys[-1] = 2**64-1
            series(keys + keys[::-1],total)
    out = subprocess.check_output([sys.argv[1]],input=inputs)
    assert len(out)==len(expected), (len(out),len(expected))
    if out!=expected:
        i=next(i for i,(a,b) in enumerate(zip(out,expected)) if a!=b)
        raise AssertionError((i,out[i],expected[i]))
    print("steps",steps,"compared bytes",len(out))
