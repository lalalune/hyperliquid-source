"""Static controls for the paired withdrawal continuation."""
import hashlib
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
def extent(start):
    f, = (f for f in fdes if f["start"]==start)
    offset = text["offset"]+start-text["address"]
    b = data[offset:offset+f["end"]-start]
    print("FDE",hex(start),hex(f["end"]),hex(offset),hashlib.sha256(b).hexdigest())
    return b

for start, ranges in [
    (0x44d7210,[(0x44d76bd,0x44d7773)]),
    (0x368acd0,[(0x368ace1,0x368ad71),(0x368ade1,0x368aef0),
                (0x368b00e,0x368b02d),(0x368b0b0,0x368b164),
                (0x368b1d1,0x368b26a),(0x368b34d,0x368b4c5),
                (0x368b4fb,0x368b541)])]:
    body=extent(start)
    ins=list(md.disasm(body,start))
    assert sum(i.size for i in ins)==len(body)
    for i in ins:
        ops[i.address]=i
        if any(lo<=i.address<hi for lo,hi in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")

def edges(table):
    for va,kind,dest in [
        (0x44d7765,"call",0x368acd0),(0x368b027,"jne",0x368ade1),
        (0x368b1e2,"jne",0x368ade1),(0x368b219,"jne",0x368ade1),
        (0x368b424,"je",0x368b4fb),(0x368b435,"call",0x3686d90),
        (0x368b478,"call",0x3cddd50),(0x368b47f,"jne",0x368ade1),
        (0x368b490,"call",0x3686d90),(0x368b497,"je",0x368ade1),
        (0x368b537,"call",0x3cddd50),(0x368b53c,"jmp",0x368ade1)]:
        if (table[va].mnemonic,table[va].operands[0].imm)!=(kind,dest):
            return False
    return True
assert edges(ops)
for va in (0x368b1e2,0x368b219,0x368b424,0x368b47f,0x368b497):
    raw=bytearray(ops[va].bytes)
    raw[1]^=1
    assert not edges({**ops,va:next(md.disasm(bytes(raw),va))})
    print("rejected inverted branch",hex(va))
assert ops[0x368b214].operands[1].imm==65535
assert ops[0x368b49d].operands[0].size==8
assert [ops[v].operands[0].mem.disp for v in (0x368b4b7,0x368b4be)]==[8,24]
tag=ops[0x44d776e].operands[1].imm.to_bytes(2,"little")
assert tag==b"\xa2\x01"

def flip(b,bit):
    c=bytearray(b)
    if bit<len(c)*8:
        c[bit//8]^=1<<(bit%8)
    return bytes(c)

cases=bytearray()
expected=bytearray()
counts=[0]*4
snap=bytearray((13*j+1)%256 for j in range(128))
snap[7]=5
nested=bytes(snap[:8]+snap[108:])
for mode in (0,1,2,3,8,9,10,11):
    for diff,bit in ([(d,256) for d in [255,254,*range(224)]]+
                     [(255,b) for b in range(256)]):
        signer=flip(b"A"*32,bit)
        cases.extend(bytes([mode,diff])+signer)
        selected=b"" if diff==255 else flip(nested,diff)
        row=signer+bytes(72) if mode&8 else b""
        checks=b""
        if signer!=b"A"*32:
            status=0
        elif selected and (selected[:8]!=nested[:8] or selected[8:24]!=nested[8:24]
                           or selected[24:]!=nested[24:]):
            status=1
        else:
            status=2
            if not selected:
                checks=bytes([int(bool(row))])
                if not mode&1:
                    checks+=b"\x02"
                    if mode&2:
                        status=3
                        selected=nested
            row=signer+snap[16:88]
        counts[status]+=1
        expected.extend(tag+b"\xcd"*110+bytes([status,len(checks)])+checks+
                        bytes([bool(selected)])+selected+bytes([bool(row)])+row)
for level in (0,3):
    got=subprocess.check_output([Path(sys.argv[1])/f"probe{level}"],input=cases)
    assert got==expected
    print("opt",level,"cases",sum(counts),"missing/conflict/update/select",counts,
          "bytes",len(got),hashlib.sha256(got).hexdigest())
