"""Offline target linkage and two independent Rust object comparisons."""
from pathlib import Path
from hashlib import sha256
import io, re, struct, subprocess, tempfile
import capstone
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = node.read_bytes()
assert __debug__ and sha256(raw).hexdigest() == digest
print(digest, flush=True)
target = ELFFile(io.BytesIO(raw))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
def window(a, n):
    off, = target.address_offsets(a,n)
    return raw[off:off+n]

frames = subprocess.check_output(["readelf","-wf",node],text=True)
relocs = subprocess.check_output(["readelf","-Wr",node],text=True)
catalogue = Path("research/catalogue/byte-coverage.json").read_bytes()
def body(a, b, key):
    line, = re.findall(rf"^\w+ .* FDE .* pc={a:016x}\.\.{b:016x}$",frames,re.M)
    print(line, flush=True)
    data = window(a,b-a)
    import json
    pos = catalogue.index(f'{{"id":"node115-{key}-{a:x}"'.encode())
    row,_ = json.JSONDecoder().raw_decode(catalogue[pos:pos+4096].decode())
    assert (row["start"],row["end"],row["target_body_sha256"]) == (a,b,sha256(data).hexdigest())
    print(row["id"],row["target_body_sha256"], flush=True)
    for i in md.disasm(data,a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic+(" "+i.op_str if i.op_str else ""), flush=True)
    assert i.address+i.size == b
    return data

def slot(a,value):
    line, = re.findall(rf"^{a:016x} .*",relocs,re.M)
    print(line, flush=True)
    assert line.split()[2:] == (["R_X86_64_RELATIVE",hex(value)[2:]] if isinstance(value,int)
                                else ["R_X86_64_GLOB_DAT","0000000000000000",value,"+","0"])

def edge(a,dest):
    i = next(md.disasm(window(a,15),a))
    op = i.operands[0]
    assert i.mnemonic in ("call","jmp")
    if op.type == capstone.CS_OP_MEM:
        assert op.mem.base == capstone.x86.X86_REG_RIP
        assert a+i.size+op.mem.disp == dest
    else:
        assert op.imm == dest
    print(hex(a),i.bytes.hex(),i.mnemonic,hex(dest), flush=True)

def build(source, flags):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)/"obj"
        cmd = ["rustc","--edition=2021","--crate-type=cdylib","-O","--emit=obj",*flags,source]
        def once():
            subprocess.run(cmd+["-o",out],cwd=root,check=True)
            return out.read_bytes()
        data = once()
        assert data == once()
        print(cmd,"two builds",sha256(data).hexdigest(), flush=True)
        return ELFFile(io.BytesIO(data))

def compare(obj,name,a,data,spec):
    section = ".text."+name
    initial = obj.get_section_by_name(section).data()
    print(name,initial.hex(),data.hex(), flush=True)
    placed = bytearray(initial)
    rel = obj.get_section_by_name(".rela"+section)
    symbols = obj.get_section(rel["sh_link"])
    for r,(pos,kind,sym,dst) in zip(rel.iter_relocations(),spec,strict=True):
        assert (r["r_offset"],r["r_info_type"],r["r_addend"],symbols.get_symbol(r["r_info_sym"]).name)==(pos,kind,-4,sym)
        print(pos,kind,sym,-4,hex(dst), flush=True)
        edge(a+pos-(2 if kind==9 else 1),dst)
        struct.pack_into("<i",placed,pos,dst-a-pos-4)
    assert placed == data
    controls(placed,data)
    print("raw",sum(x==y for x,y in zip(initial,data)),"placed",len(data),"masks 0", flush=True)

def controls(candidate,data):
    assert candidate == data
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        assert bad != candidate
    print(len(data),"one-bit controls", flush=True)

def main():
    for site in (0x5ce83b8,0x5ce848a):
        edge(site,0x64ecc50)
    slot(0x64ecc50,0x5ce8660)
    slot(0x64dfe58,0x5c98b40)
    slot(0x64df4a0,0x635de30)
    slot(0x64e20d8,"free@GLIBC_2.2.5")
    a,b = 0x5ce8660,0x5c98b40
    outer = body(a,0x5ce86cf,"rsc")
    inner = body(b,0x5c98b89,"thinlto")
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp)/"tests"
        subprocess.run(["rustc","--edition=2021","--test","scope.rs","-o",exe],cwd=root,check=True)
        assert "1 passed; 0 failed" in subprocess.check_output([exe],text=True)
        print("108 synthetic release paths passed", flush=True)
    obj = build("scope.rs",["-Cforce-frame-pointers=no"])
    compare(obj,"scope_end",a,outer,[
        (23,9,"finish_thread",0x64dfe58),(59,9,"release",0x64df4a0),
        (99,9,"release",0x64df4a0),(107,4,"_Unwind_Resume",0x63f0a50)])
    assert re.search(r"^0072c208 .* FDE .* pc=0000000005ce8660\.\.",frames,re.M)
    field = target.get_section_by_name(".eh_frame")["sh_addr"]+0x72c208+17
    assert window(field-1,1)==b"\x04"
    table = field+struct.unpack("<i",window(field,4))[0]
    lsda = window(table,12)
    print("LSDA",hex(table),lsda.hex(), flush=True)
    assert lsda[:8] == bytes.fromhex("ffff010815064700")
    controls(obj.get_section_by_name(".gcc_except_table.scope_end").data(),lsda)
    obj = build("scope.rs",["-Cforce-frame-pointers=yes"])
    compare(obj,"thread_end",b,inner,[(34,9,"release",0x64df4a0),(62,9,"free",0x64e20d8)])

if __name__ == "__main__":
    main()
