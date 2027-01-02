"""Compare both diagnostic adapter writers, keeping helper and data gaps visible."""
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parent
h = runpy.run_path(str(root.parent / "scope-release-5ce8660/replay.py"))
slot, window, controls = (h[k] for k in ("slot", "window", "controls"))
obj = h["build"]("../" + root.name + "/writers.rs", [])
for site, dest in [(0x64c6600,0x5cf3090),(0x64c6608,0x5cf17c0),
                   (0x64dffc0,"write@GLIBC_2.2.5"),(0x64dffc8,"__errno_location@GLIBC_2.2.5"),
                   (0x64df570,0x16817e0),(0x64c6428,0x94d44a),(0x64c6440,0x43870c)]:
    slot(site, dest)
h["edge"](0x63f0a50,0x64ee178)

def refs(sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        sub = obj.get_section(idx) if isinstance(idx, int) else None
        if not (sym["st_value"] == 0):
            raise AssertionError()
        yield r["r_offset"], r["r_info_type"], sym.name or sub.name, r["r_addend"], sub

roles = [(9,"write",0x64dffc0),(9,"__errno_location",0x64dffc8),
         (4,"5retry",0x5cee460),(2,".data.rel.ro",0x64c6428),
         (4,"drop_in_place$LT$std..io..error..repr_bitpacked",0x5cf1a20),
         (2,".data.rel.ro",0x64c6440),(9,"16slice_index_fail",0x64df570),
         (4,"_Unwind_Resume",0x63f0a50)]
for name, a, end, key, fde, lsda, offsets in [
    ("string",0x5cf3090,0x5cf3183,"rust-vendor-w5-rust-std",0x72d6ac,0x4042ec,
     [41,48,150,166,184,212,227,239]),
    ("character",0x5cf17c0,0x5cf1934,"rust-vendor-w5-rust-core",0x72d298,0x404034,
     [177,184,278,294,313,341,356,368]),
]:
    expected = h["body"](a,end,key)
    sec = obj.get_section_by_name(".text."+name)
    raw = sec.data()
    print(name,raw.hex())
    placed = bytearray(raw)
    for (off,k,sym,add,sub),pos,(kind,tag,dst) in zip(refs(sec), offsets, roles, strict=True):
        if not ((off,k,add) == (pos,kind,-4) and tag in sym):
            raise AssertionError()
        print(off,k,sym,add,hex(dst))
        if kind == 2:
            (at,t,child,bias,payload), = refs(sub)
            if not ((at,t,bias)==(0,1,0)):
                raise AssertionError()
            print(child,sub.data().hex(),payload.data().hex())
            if dst == 0x64c6428:
                controls(sub.data(),window(dst,24))
                controls(payload.data(),window(0x94d44a,28))
            else:
                if not (len(sub.data())==24 and sub.data()!=window(dst,24)):
                    raise AssertionError()
                print("location mismatch",window(dst,24).hex())
        if kind == 4:
            h["edge"](a+off-1,dst)
            if sub:
                print("local helper",len(sub.data()),sub.data().hex())
        struct.pack_into("<i",placed,off,dst-a-off+add)
    controls(placed,expected)
    wrong = bytearray(placed)
    for pos,dst in [(offsets[2],0x5cf1a20),(offsets[4],0x5cee460)]:
        struct.pack_into("<i",wrong,pos,dst-a-pos-4)
    if not (wrong != expected):
        raise AssertionError()
    print(dict(name=name,raw_equal=sum(x==y for x,y in zip(raw,expected)),
               placed_equal=len(expected),extent=end-a,masks=0,swapped_rejected=True))
    if not (any(x.startswith(f"{fde:08x} ") and f"pc={a:016x}.." in x for x in h["frames"].splitlines())):
        raise AssertionError()
    field = h["target"].get_section_by_name(".eh_frame")["sh_addr"] + fde + 17
    if not (window(field-1,1)==b"\x04" and field+struct.unpack("<i",window(field,4))[0]==lsda):
        raise AssertionError()
    table = obj.get_section_by_name(".gcc_except_table."+name).data()
    print("LSDA",hex(lsda),table.hex())
    controls(table,window(lsda,20))

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"fake"
    subprocess.run(["rustc","--edition=2021","-O","--test",root/"writers.rs","-o",exe],check=True)
    if not ("1 passed; 0 failed" in subprocess.check_output([exe],text=True)):
        raise AssertionError()
    print("156 scripted writes and empty string passed")
