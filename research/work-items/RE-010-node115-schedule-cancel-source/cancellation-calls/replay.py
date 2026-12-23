import hashlib
import runpy
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

sha = lambda data: hashlib.sha256(data).hexdigest()
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest and capstone.__version__ == "5.0.7"
print("RE-010 Linux x86-64 #115", digest)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
import struct

decoder.detail=True
a,b=0x22ba390,0x22bf3b0
length=2549
ends={r["start"]:r["end"] for r in records}

def decode(lo,end):
    assert ends[lo]==end
    raw=image.get(lo,end-lo)
    ins=list(decoder.disasm(raw,lo))
    assert sum(i.size for i in ins)==len(raw)
    print("FDE",hex(lo),hex(end),len(raw),sha(raw))
    return ins

def line(i):
    return f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()

def field(i):
    if i.mnemonic=='call' and i.bytes[0]==0xe8:
        return i.imm_offset,i.operands[0].imm,'direct'
    if i.mnemonic in ('call','lea') and i.disp_size==4 and i.operands[-1].mem.base==capstone.x86.X86_REG_RIP:
        return i.disp_offset,i.address+i.size+i.disp,i.mnemonic
    assert i.mnemonic!='call'
    return None

def equivalent(i,j):
    if i.size!=j.size or i.address-a!=j.address-b:
        return False
    f,g=field(i),field(j)
    if f is None:
        return g is None and i.bytes==j.bytes
    off,_,_=f
    return f==g and off+4==i.size and i.bytes[:off]==j.bytes[:off]

left,right=decode(a,a+length),decode(b,b+length)
slots={0x642e318,0x642fbc0}
fields=[]
for i,j in zip(left,right,strict=True):
    assert equivalent(i,j)
    print(line(i),"|",hex(j.address),j.bytes.hex())
    if (f:=field(i)):
        off,va,kind=f
        fields.append(j.address-b+off)
        print(kind,hex(va),line(j))
        if kind=="call":
            slots.add(va)
        if kind=="lea":
            print("shared data",hex(va),image.get(va,24).hex())

with path.open("rb") as stream:
    elf=ELFFile(stream)
    rel=elf.get_section_by_name(".rela.dyn")
    symbols=elf.get_section(rel["sh_link"])
    for addr,info,addend in struct.iter_unpack("<QQq",rel.data()):
        if addr in slots:
            slots.remove(addr)
            if info==8:
                print("RELATIVE",hex(addr),hex(addend))
                if addr in (0x642e318,0x642fbc0):
                    assert addend==0x43a956
                    size,row,col=struct.unpack("<QII",image.get(addr+8,16))
                    assert size==95
                    print("location",image.get(addend,size).decode(),row,col)
                if addr==0x64e4df0:
                    assert addend==0x4f3b740
            else:
                name=symbols.get_symbol(info>>32).name
                assert info&0xffffffff==6 and name=="memcpy" and addend==0
                print("GLOB_DAT",hex(addr),name)
assert not slots and len(fields)==21
x,y=image.get(a,length),image.get(b,length)
assert sum(i==j for i,j in zip(x,y))==2491
for offset in [0]+fields:
    changed=bytearray(y)
    changed[offset]^=1
    assert not all(equivalent(i,j) for i,j in zip(left,decoder.disasm(changed,b)))
    print("reject spot flip",offset)
print('{"length":2549,"equal":2491,"fields":21,"outside_fields_equal":2465,"rejected":22}')

for lo,end,begin,stop in [
 (0x23e33b0,0x23e3674,0x23e350e,0x23e3628),
 (0x23e3680,0x23e3b31,0x23e37ff,0x23e3ae8),
 (0x243c310,0x243c3f4,0x243c310,0x243c3f4),
 (0x1d324d0,0x1d32ad1,0x1d325b0,0x1d32643),
 (0x2444c50,0x2444f92,0x2444c50,0x2444f92),
 (0x4f3b740,0x4f3b855,0x4f3b740,0x4f3b855)]:
    for i in decode(lo,end):
        if begin<=i.address<stop or 'r9d' in i.op_str:
            print(line(i))
for site,dest in [(0x23f665e,a),(0x23e39b8,b),(0x22babed,0x243c310),
 (0x243c39e,0x1d324d0),(0x23e3596,0x2444c50),(0x23e3a36,0x2444c50),
 (0x23e35c8,0x23ce3e0),(0x23e3a83,0x23d0600),
 (0x23e3608,0x2dcb040),(0x23e3ac8,0x2dcc500)]:
    assert image.get(site,5)==b'\xe8'+struct.pack('<i',dest-site-5)
    print("E8",hex(site),hex(dest),hex(ends[dest]))

# Cross-check decision points against their exact decoded operands.
for site,want in {
    0x22bac28:"cmp r14, 0x15", 0x22bac59:"jae 0x22bac83",
    0x22bace5:"jb 0x22baccf", 0x1d32601:"cmp rdx, rbx",
    0x1d32619:"jne 0x1d32817", 0x1d325bd:"inc qword ptr [r8]",
    0x23e35b0:"mov rsi, qword ptr [rax + rcx*8 + 8]",
    0x23e3a50:"mov rsi, qword ptr [rax + rcx*8 + 8]",
    0x23e35f9:"je 0x23e3628", 0x23e3ab6:"je 0x23e3ae8",
}.items():
    def matches(raw):
        inst=next(decoder.disasm(raw,site),None)
        return inst and inst.mnemonic+" "+inst.op_str==want
    raw=next(decoder.disasm(image.get(site,15),site)).bytes
    assert matches(raw)
    raw[-1]^=1
    assert not matches(raw)
    print("reject decision",hex(site),raw.hex(),want)
