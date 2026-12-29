"""RE-004 #3908. Compare typed relocatable Rust bodies with node #115."""
import hashlib
from pathlib import Path
import subprocess as sp
import tempfile
import elftools
from elftools.elf.elffile import ELFFile
import capstone

p = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
def digest(data):
    return hashlib.sha256(data).hexdigest()

assert digest(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115",digest(b),"pyelftools",elftools.__version__,"capstone",capstone.__version__)
print(sp.check_output(["rustc","-Vv"],text=True).strip())
frames = set(s.split("pc=")[-1] for s in sp.check_output(["readelf","-wf",target],text=True).splitlines())
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True
with target.open("rb") as f:
    section=ELFFile(f).get_section_by_name(".text")
    delta=section["sh_addr"]-section["sh_offset"]
    assert delta==4096
dyn=sp.check_output(["readelf","-Wr",target],text=True).splitlines()
def slot(va,kind,symbol):
    line,=(s for s in dyn if s.startswith(f"{va:016x} "))
    print(line)
    assert line.split()[2]==kind and line.split()[-1 if kind.endswith("RELATIVE") else 4]==symbol

slot(0x64df568,"R_X86_64_GLOB_DAT","memmove@GLIBC_2.2.5")
slot(0x64e5d18,"R_X86_64_RELATIVE","57fdd80")
slot(0x64df6b8,"R_X86_64_RELATIVE","1680e80")

def build(tmp):
    obj=Path(tmp)/"typed.o"
    exe=Path(tmp)/"check"
    sp.run(["rustc","--edition=2024","-O","-C","overflow-checks=yes",
            f"--emit=obj={obj},link={exe}",p/"probe.rs"],check=True)
    print(sp.check_output([exe],text=True).strip())
    out={}
    with obj.open("rb") as f:
        elf=ELFFile(f)
        sym=elf.get_section_by_name(".symtab")
        for name in ["binary_search_by","insert_mut","wrap_copy"]:
            s,=(x for x in sym.iter_symbols() if x["st_info"]["type"]=="STT_FUNC"
                and "vec_deque" in x.name and name in x.name)
            sec=elf.get_section(s["st_shndx"])
            code=sec.data()
            assert s["st_value"]==0 and len(code)==s["st_size"]
            rel=elf.get_section_by_name(".rela"+sec.name)
            fixes=[] if rel is None else [(r["r_offset"],r["r_info_type"],
                sym.get_symbol(r["r_info_sym"]).name,r["r_addend"]) for r in rel.iter_relocations()]
            out[name]=code,fixes
    return out

with tempfile.TemporaryDirectory() as tmp:
    built=build(tmp)
    assert built==build(tmp)
    # Keep the same layout but change the ordering on either side of zero.
    mutant=Path(tmp)/"unsigned.rs"
    source=(p/"probe.rs").read_text(encoding="utf-8")
    source=source.replace("../../../../src/",str(Path("src").resolve())+"/")
    source=source.replace("row.date.cmp(&key)","(row.date as u32).cmp(&(key as u32))")
    mutant.write_text(source, encoding="utf-8")
    unsigned=Path(tmp)/"unsigned.o"
    sp.run(["rustc","--edition=2024","-O","-C","overflow-checks=yes",
            "--emit=obj","-o",unsigned,mutant],check=True)
    with unsigned.open("rb") as f:
        elf=ELFFile(f)
        sec,=(s for s in elf.iter_sections() if s.name.startswith(".text.") and
              "vec_deque" in s.name and "binary_search_by" in s.name)
        wrong=sec.data()
    assert wrong!=built["binary_search_by"][0]
    print("unsigned search rejected",len(wrong),digest(wrong))
for name,(code,fixes) in built.items():
    print(name,len(code),digest(code),fixes)
    print("object",code.hex())

def body(va,n):
    assert f"{va:016x}..{va+n:016x}" in frames
    return b[va-delta:va-delta+n]

def dest(i):
    assert i.mnemonic=="call"
    print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    return i.address+i.size+i.disp if i.disp_size else i.operands[0].imm

for base,search,insert,wrap in [(0x2dc53e0,0x24c9d70,0x24bba70,0x24de8f0),
                               (0x4dd2240,0x57f6400,0x57ee350,0x580fa10)]:
    caller={i.address-base:i for i in md.disasm(body(base,1199),base)}
    assert dest(caller[0x186])==search and dest(caller[0x279])==insert
    ins=list(md.disasm(body(insert,261),insert))
    assert [dest(i) for i in ins if i.mnemonic=="call"]==[0x64e5d18,wrap,wrap,0x64df6b8]
    branch=next(i for i in ins if i.address==insert+0x40)
    assert branch.mnemonic=="jae" and branch.operands[0].imm==insert+0x89
    print("equal distance moves head",branch.bytes.hex())
    for va,n,name in [(search,320,"binary_search_by"),(insert,261,"insert_mut"),(wrap,725,"wrap_copy")]:
        target_body=body(va,n)
        print("FDE",hex(va),hex(va+n),digest(target_body),target_body.hex())
        code,fixes=built[name]
        if name=="insert_mut":
            assert len(code)!=n
            print("extent mismatch",len(code),n)
            continue
        assert len(code)==n and len(fixes)==(9 if name=="wrap_copy" else 0)
        linked=bytearray(code)
        for off,typ,symbol,addend in fixes:
            assert (typ,symbol,addend)==(9,"memmove",-4)
            assert code[off:off+4]==bytes(4)
            relative=0x64df568+addend-(va+off)
            linked[off:off+4]=relative.to_bytes(4,"little",signed=True)
        assert linked==target_body
        print(name,"raw",sum(x==y for x,y in zip(code,target_body)),"resolved",n)
        for j in range(n):
            linked[j]^=1
            assert linked!=target_body
            linked[j]^=1
        print(n,"single byte changes rejected")
        if fixes:
            for off,*_ in fixes:
                linked[off:off+4]=(0x64df570-4-va-off).to_bytes(4,"little",signed=True)
            assert linked!=target_body
            print("adjacent GOT slot rejected")
