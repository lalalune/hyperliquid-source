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

assert imm(0x44d734e)==0x46e1cb0 and imm(0x44d7382)==0x4303490
assert imm(0x44d7353)==1 and ops[0x44d7357].mnemonic=='jne' and imm(0x44d7357)==0x44d738e
assert imm(0x44d738c)==0x44d73ce
call=ops[0x44d73c1]
assert call.address+call.size+call.operands[0].mem.disp==0x64e0ad8
for base in (0x46e1cb0,0x4303490):
    for i in md.disasm(extent(base),base):
        ops[i.address]=i
        if 0x46e200f<=i.address<=0x46e201a or 0x46e20df<=i.address<=0x46e20ea or i.address<0x43034ee:
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
assert imm(0x46e2017)==0 and imm(0x46e20e7)==1
def spans(sites,index):
    result=[]
    for site in sites:
        op=ops[site].operands[index]
        result.extend(range(op.mem.disp,op.mem.disp+op.size))
    return result
err=spans([0x44d7366,0x44d7359],1)
ok=spans([0x44d738e,0x44d7394],1)
assert err==spans([0x46e20e3,0x46e20df],0)==list(range(8,32))
assert ok==spans([0x46e2013,0x46e200f],0)==list(range(1,33))
assert ops[0x44d73b1].operands[1].mem.disp==0x160
assert ops[0x44d73b9].operands[1].mem.disp==0xa0
def record(case,bit,mutation=''):
    r=bytearray(range(128))
    frame=bytearray(range(130,163))
    frame[0]=int(case==1)
    if bit<264:
        frame[bit//8]^=1<<(bit%8)
    elif bit<840:
        r[16+(bit-264)//8]^=1<<(bit%8)
    encoded=bytes(224)
    error=bytes(24)
    args=bytes(104)
    later=False
    out=bytearray([165]*112)
    if case==0:
        tag=imm(0x44d730e)
        out[8:16]=pack('<Q',limit)
    else:
        encoded=word(160)+bytes(12)+r[a:a+20]+bytes(12)+r[b:b+20]+bytes(24)+r[:8][::-1]+bytes(24)+r[8:16][::-1]+word(17)+b'requestWithdrawal'+bytes(15)
        if frame[0]==1 or (mutation=='truthy' and frame[0]):
            error=bytes(frame[i-(mutation=='error')] for i in err)
            tag=imm(0x44d73d3)
            out[8:16]=error[-8:]
        else:
            args=bytes(r[i] for i in aux)+bytes(frame[i-(mutation=='ok')] for i in ok)
            if case==2:
                tag=imm(0x44d73d3)
                out[8:16]=bytes([2]*8)
            elif case==3:
                tag=imm(0x44d7482)
            else:
                later=True
                tag=imm(0x44d77c0) if case==5 else 0x404
                if case!=5:
                    out[:]=bytes([4]*112)
    out[:2]=pack('<H',tag)
    return encoded+error+args+bytes([later])+out
def stream(m=''):
    return b''.join(record(c,i,m) for c in range(6) for i in range(841))
expected=stream()
for level in (0,3):
    actual=subprocess.check_output([root/f'probe{level}'])
    assert actual==expected
    print(level,5046,len(actual),sha(actual))
    for m in ('truthy','error','ok'):
        changed=sum(a!=b for a,b in zip(actual,stream(m)))
        assert changed
        print(m,changed)
