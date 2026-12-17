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

from struct import pack
root = Path(sys.argv[1])
def sha(b):
    return hashlib.sha256(b).hexdigest()

wrapper=extent(0x44d7210)
for i in md.disasm(wrapper,0x44d7210):
    ops[i.address]=i
    if i.address<0x44d7317 or 0x44d734e<=i.address<=0x44d73d8 or i.address>=0x44d7482 and i.address<0x44d7810:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
assert i.address+i.size==0x44d7860
def imm(site):
    return ops[site].operands[-1].imm
limit=imm(0x44d7270)
assert ops[0x44d727d].mnemonic=='jae' and imm(0x44d727d)==0x44d730e
assert imm(0x44d72db)==5 and imm(0x44d7765)==0x368acd0
assert imm(0x44d74be)==imm(0x44d776e)==0x1a2
assert ops[0x44d74a4].operands[1].mem.disp==2
assert ops[0x44d74a9].operands[1].mem.disp==18
assert imm(0x44d76b3)==imm(0x44d75b5)==0x44d77c0
assert ops[0x44d778c].mnemonic=='je' and imm(0x44d778c)==0x44d73dc
assert imm(0x44d779c)==104
aux=[]
for va in [0x44d7261,0x44d7254,0x44d7247,0x44d723a,0x44d722e]:
    op=ops[va].operands[1]
    aux.extend(range(op.mem.disp,op.mem.disp+op.size))
assert aux==list(range(16,88))
a,b=[ops[v].operands[1].mem.disp for v in [0x44d72b5,0x44d7289]]
assert (a,b)==(88,108)
def word(x):
    return x.to_bytes(32,'big')

def fixture(case,bit,mutant=None):
    r=bytearray(range(128))
    if bit<1024:
        r[bit//8]^=1<<(bit%8)
    if case==0:
        r[:8]=pack('<Q',limit)
    x=int.from_bytes(r[:8],'little')
    y=int.from_bytes(r[8:16],'little')
    first=x<limit+(mutant=='guard')
    second=first and case not in (1,2)
    abi=bytes(224)
    reply=bytearray([0xa5]*112)
    marker=0
    selected=bytearray(r[:8]+r[b:b+20])
    if case==7:
        selected[-1]^=1
    present=case in (7,10)
    row=bytes(104)
    if first:
        abi=word(160)+bytes(12)+r[a:a+20]+bytes(12)+r[b:b+20]+word(x)+word(y)+word(17)+b'requestWithdrawal'+bytes(15)
    if not first:
        tag=imm(0x44d730e)
        reply[8:16]=r[:8]
    elif case==1:
        tag=imm(0x44d73d3)
        reply[8:16]=bytes([0xab])*8
    elif case==2:
        tag=imm(0x44d7482)
    elif case==3:
        tag=0x2a2
        reply[:]=bytes([0x85])*112
    elif case in (4,5) and mutant!='miss':
        tag=imm(0x44d77c0)
    else:
        tag=imm(0x44d776e)
        if case in (6,7):
            marker=case-5
        else:
            marker=4 if case==9 or case==8 and mutant=='tie' else 3
            present|=marker==4 or case==11
            row=bytes([0x85])*32+(bytes([0xfe])*72 if case==11 else bytes(r[j+(mutant=='offset')] for j in aux))
    reply[:2]=pack('<H',tag)
    return bytes([first,second,marker,case!=4])+abi+reply+bytes([case not in (4,5)])+(selected if present else bytes(28))+row

expected=b''.join(fixture(c,bidx) for c in range(12) for bidx in range(1025))
for level in [0,3]:
    actual=subprocess.check_output([root/f'probe{level}'])
    assert actual==expected,next((i//473,i%473) for i,(x,y) in enumerate(zip(actual,expected)) if x!=y)
    print('opt',level,'cases',12*1025,'bytes',len(actual),sha(actual))
    for c,mutation in [(0,'guard'),(5,'miss'),(8,'tie'),(9,'offset')]:
        p=(c*1025+1024)*473
        assert actual[p:p+473]!=fixture(c,1024,mutation)
        print('rejected',mutation)
