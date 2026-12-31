"""Join write_all and the destructor roles by emitted symbol, not target bytes."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import struct

root = Path(__file__).resolve().parent
# Replay the earlier independent loop as the negative data/helper control.
baseline = runpy.run_path(str(root.parent / "scope-writers-5cf17c0/replay.py"))
h = baseline["h"]
window, slot, controls = (h[k] for k in ("window", "slot", "controls"))
slot(0x64df4a0,0x635de30)
print("standard write_all", flush=True)
flags = ["--cfg","pointer","-Cllvm-args=-inline-cold-callsite-threshold=500"]

def compile_at(threshold):
    return h["build"]("../"+root.name+"/adapter.rs",flags+[f"-Cllvm-args=-inline-threshold={threshold}"])

obj = compile_at(225)
alternate = compile_at(325)

def section(o, fragment):
    sec, = [s for s in o.iter_sections() if s.name.startswith(".text.") and fragment in s.name]
    return sec

def check_table(sec, o, addr):
    table = o.get_section_by_name(".gcc_except_table"+sec.name[5:]).data()
    print(hex(addr),table.hex(), flush=True)
    controls(table,window(addr,20 if sec.name in (".text.string",".text.character") else 16))

pointer = section(obj,"drop_in_place$LT$std..io..error..Error")
wrapper = section(obj,"7dispose")
value = section(alternate,"7dispose")
assert wrapper.name == value.name and len(wrapper.data()) == 15
print("unmatched",wrapper.name,wrapper.data().hex(), flush=True)
for sec,o,a,delta,lsda in [(pointer,obj,0x5cee460,3,0x403d18),(value,alternate,0x5cf1a20,0,0x404048)]:
    expected = h["body"](a,a+206+delta,"w20-unattributed-b")
    spec = [(p+delta,9,"release",0x64df4a0) for p in (104,131,178,194)]
    spec.append((202+delta,4,"_Unwind_Resume",0x63f0a50))
    h["compare"](o,sec.name[6:],a,expected,spec)
    check_table(sec,o,lsda)

# The sibling relocation reader uses its own object symbol table.
def references(sec):
    rel = obj.get_section_by_name(".rela"+sec.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        sub = obj.get_section(idx) if isinstance(idx,int) else None
        assert sym["st_value"]==0
        yield r["r_offset"],r["r_info_type"],sym.name or sub.name,r["r_addend"],sub

roles = baseline["roles"].copy()
roles[2] = (4,pointer.name,0x5cee460)
roles[4] = (4,wrapper.name,0x5cf1a20)
for name,a,n,other,lsda in [(".text.string",0x5cf3090,243,208,0x4042ec),
                            (".text.character",0x5cf17c0,372,352,0x404034)]:
    sec = obj.get_section_by_name(name)
    raw = sec.data()
    previous = baseline["obj"].get_section_by_name(name)
    assert raw == previous.data()
    negative = alternate.get_section_by_name(name).data()
    print(name,raw.hex(),"unmatched alternate",len(negative),negative.hex(), flush=True)
    assert len(negative)==other!=n
    placed = bytearray(raw)
    for (pos,k,sym,add,sub),prior,(kind,tag,dst) in zip(references(sec),baseline["refs"](previous),roles,strict=True):
        print(pos,k,sym,add,hex(dst), flush=True)
        assert (pos,k,add)==(prior[0],kind,-4) and tag in sym
        if k==2:
            (off,t,child,bias,data), = references(sub)
            assert (off,t,bias)==(0,1,0)
            addr,size = (0x43870c,73) if dst==0x64c6440 else (0x94d44a,28)
            print(child,sub.data().hex(),data.data()[:size].hex(), flush=True)
            controls(sub.data(),window(dst,24))
            controls(data.data()[:size],window(addr,size))
            if size==73:
                assert prior[4].data()!=sub.data()
                assert struct.unpack("<QQII",sub.data())==(0,73,1881,36)
        struct.pack_into("<i",placed,pos,dst-a-pos+add)
    controls(placed,window(a,n))
    check_table(sec,obj,lsda)
    print(name,"placed",n,"masks 0", flush=True)

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"fixture"
    subprocess.run(["rustc","--edition=2021","-O","--test",root/"adapter.rs","-o",exe],check=True)
    assert "1 passed; 0 failed" in subprocess.check_output([exe],text=True)
    print("64 replacement, retry, unwind and count cases passed", flush=True)
