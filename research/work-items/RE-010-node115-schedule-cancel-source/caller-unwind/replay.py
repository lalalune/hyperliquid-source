"""Match Additional unwind routing with both inlined schedule-cancel cleanups."""
import runpy
import struct
from pathlib import Path

u = runpy.run_path(str(Path(__file__).resolve().parent.parent/"tree-unwind/replay.py"))
base, image = u["base"], u["image"]
decoder = base["decoder"]
edges = base["edges"]
assert edges[3:] == [(96,9,-4,"sdallocx"),(104,4,-4,"_Unwind_Resume")]
print("object", edges)

def check(code, va):
    linked = bool(va)
    pos = 353 if linked else 73
    exc, cap, owner = ("r14","r15","rbx") if linked else ("rbx","r14","r15")
    ins = list(decoder.disasm(code[pos:],va+pos))
    assert len(ins)==9 and ins[-1].address+5 == va+len(code)
    ops = [(i.mnemonic+" "+i.op_str).strip() for i in ins]
    assert ops[:6] == [f"mov {exc}, rax",f"test {cap}, {cap}",
                       f"je {hex(ins[7].address)}",f"mov rdi, qword ptr [{owner} + 8]",
                       f"imul rsi, {cap}, 0xe0","xor edx, edx"], ops
    assert ops[7] == f"mov rdi, {exc}"
    assert ins[6].bytes[:2]==b"\xff\x15" and ins[8].bytes[0]==232
    for i, dest in [(ins[6],0x64df4a0),(ins[8],0x63f0a50)]:
        disp = struct.unpack("<i",i.bytes[-4:])[0]
        assert (i.address+i.size+disp==dest if linked else disp==0)
    return ins

def record(code, va):
    for i in check(code,va):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).strip())
    count = 0
    for pos in range(len(code)-35,len(code)):
        bad = bytearray(code)
        bad[pos] ^= 1
        try:
            check(bytes(bad),va)
        except AssertionError:
            count += 1
    print("pad corruptions rejected",count)
    assert count == 35

obj = base["outer"]
record(obj,0)
for start, offset, table in [(0x242dfc0,0x4631f8,0x21a584),(0x242e150,0x463264,0x21a594)]:
    _,_,x,y = u["compare"](base["caller"],start,offset,table)
    assert u["rows"](x) == [(0,30,0,0),(30,38,73,0),(38,108,0,0)]
    assert u["rows"](y) == [(90,98,353,0),(98,388,0,0)]
    code = image.get(start,388)
    for buf,va,begin in [(obj,0,30),(code,start,90)]:
        protected = list(decoder.disasm(buf[begin:begin+8],va+begin))
        assert len(protected)==2 and protected[0].op_str==("rdi, rbx" if va else "r15, rdi")
        assert protected[0].mnemonic=="mov" and protected[1].bytes[0]==232
        for i in protected:
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        assert buf[begin+8:begin+11].hex()==("4d85ff" if va else "4d85f6")
    assert code[14:20].hex()=="4889fb4c8b3f" and obj[5:8].hex()=="4c8b37"
    print("owner/cap",code[14:20].hex(),obj[5:8].hex())
    record(code,start)
    print("pad raw equal",sum(i==j for i,j in zip(code[-35:],obj[-35:])),"of 35")
    for off in (169,230):
        assert 98<=off and off+5<=388
        print("tree call, no pad",hex(start+off),code[off:off+5].hex())

plt = image.get(0x63f0a50,6)
assert plt[:2]==b"\xff\x25" and 0x63f0a56+struct.unpack("<i",plt[2:])[0]==0x64ee178
with base["path"].open("rb") as f:
    elf = base["ELFFile"](f)
    sec = elf.get_section_by_name(".rela.plt")
    entry, = [r for r in sec.iter_relocations() if r["r_offset"]==0x64ee178]
    name = elf.get_section(sec["sh_link"]).get_symbol(entry["r_info_sym"]).name
    assert (name,entry["r_info_type"],entry["r_addend"])==("_Unwind_Resume",7,0)
    print("PLT 0x63f0a50",plt.hex(),"JUMP_SLOT 0x64ee178",name)

# Check direct cursor operands across the complete callee, including cold code.
from capstone.x86 import X86_OP_MEM, X86_REG_RSI
decoder.detail = True
for label,body in [("object",u["n"]["raw"]),("target",u["n"]["body"])]:
    accesses = []
    print(label)
    for i in decoder.disasm(body,0x244b6e0):
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RSI:
                assert not op.mem.index
                assert 0<=op.mem.disp and (op.mem.disp+op.size<=32 or
                                            (op.mem.disp,op.size)==(64,8))
                accesses.append((op.mem.disp,op.size))
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==0x244ba8a
    assert {a for a,_ in accesses}=={0,8,16,24,64}
    print("direct RSI operands",len(accesses),"second endpoint",0)
