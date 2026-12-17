"""Static branch destinations from #115. Model successful/missing map lookups."""
import itertools
import subprocess
import sys
from pathlib import Path

elf = Path(sys.argv[1]).read_bytes()
pins = {0x562:"0f84f0040000",0x659:"7485",0x6c9:"7448",0x70d:"0f85cdfeffff",
        0x789:"0f8441010000",0x7c2:"0f8408010000",0x83d:"0f849dfdffff",
        0x8bb:"483b8108030000",0x8c2:"0f8218fdffff",0x8db:"7408",
        0x91e:"48ff4c2470",0x928:"0f85bcfcffff",0x953:"0f8387fcffff",
        0xa1d:"0f8490feffff"}
base = 0x3d5d000 - 0x1000
body = elf[base:base+0xaa8]

def matches(b):
    return all(b[i:i+len(h)//2].hex()==h for i,h in pins.items())

assert matches(body)
for i in pins:
    bad = bytearray(body)
    bad[i] ^= 1
    assert not matches(bad)

def target(i):
    end = i + len(pins[i])//2
    return end + int.from_bytes(body[i+(2 if body[i]==15 else 1):end],"little",signed=True)

assert target(0x562)==0xa58 and target(0x928)==0x5ea
assert target(0x6c9)==0x713 and target(0xa1d)==0x8b3
assert target(0x789)==target(0x7c2)==0x8d0
assert target(0x659)==target(0x70d)==target(0x83d)==target(0x953)==target(0x8c2)==0x5e0
values = [0,1,2**63,2**64-1]
def reference(profiles,protected,m,code,left):
    out = 0
    for i,w in [(2,0),(0,7),(1,9)]:
        if not left:
            break
        pc = target(0x6c9 if profiles & 1<<i else 0x659)
        if pc==0x713:
            if protected & 1<<i:
                pc=target(0x789)
            elif m==0:
                pc=target(0x7c2)
            else:
                slot=code//5**i%5
                pc=target(0xa1d if slot else 0x83d)
                if pc==0x8b3:
                    pc=target(0x8c2) if values[slot-1]<m else 0x8d0
        if pc==0x8d0:
            out |= (1+w)<<(8*i)
            left-=1
    return out

actual = subprocess.check_output([sys.argv[2]]).splitlines()
vectors = itertools.product(range(8),range(8),values,range(125),[0,1,2,2**64-1])
for case,result in zip(vectors,actual,strict=True):
    assert reference(*case)==int(result), (case,result)
print("vectors",len(actual),"corruptions rejected",len(pins))
