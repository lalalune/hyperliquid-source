"""RE-006 #3915. Two independent Rust builds and offline #115 step release replay."""
from pathlib import Path
import argparse
import hashlib
import itertools
import json
import os
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIR = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from byte_progress import compare
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x594AAC0
END = 0x594AB83
FREE = 0x635DE30
SLOT = 0x64DF4A0
FIELDS = (46, 86, 117, 148, 189)
LIMIT = 1 << 63
PACK = HERE / "release.json"
SHARD = ROOT / "research/byte-windows/ob-spotloop.json"


def check(good, why):
    if not good:
        raise ValueError(why)


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("corruption survived")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(im, addr, n):
    p = im.offset(addr)
    check(im.offset(addr + n - 1) == p + n - 1, "file range")
    return im.blob[p:p+n]


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def extract(path, selector):
    with path.open("rb") as f:
        elf = ELFFile(f)
        check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "target")
        syms = elf.get_section_by_name(".symtab")
        sym, = [s for s in syms.iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and selector in s.name]
        sec = elf.get_section(sym["st_shndx"])
        check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size and
              sec.name == ".text." + sym.name, "complete section")

        def relocations(s):
            table = elf.get_section_by_name(".rela"+s.name)
            check(elf.get_section(table["sh_info"]).name == s.name, "relocation ownership")
            for r in table.iter_relocations():
                ref = syms.get_symbol(r["r_info_sym"])
                symbol = ref.name or elf.get_section(ref["st_shndx"]).name
                yield dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                           symbol=symbol, width=4)

        eh = elf.get_section_by_name(".eh_frame")
        ref, = [r for r in relocations(eh) if r["symbol"] == sec.name]
        check(ref["kind"] == 2 and ref["addend"] == 0, "FDE PC32")
        off = ref["offset"]-8
        raw = eh.data()
        cie_off = off+4-u32(raw,off+4)
        check(0 <= cie_off < off, "CIE reference")
        cie = raw[cie_off:cie_off+4+u32(raw,cie_off)]
        fde = raw[off:off+4+u32(raw,off)]
        return sym.name, sec.data(), list(relocations(sec)), cie, fde


def build(d, units=1):
    d.mkdir()
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=staticlib",
                    "--crate-name", "ob", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units="+str(units), "-Csave-temps", "-Crelocation-model=pie",
                    "-Clto=thin", "--out-dir", d, HERE/"release.rs"], cwd=ROOT, check=True)
    objs = list(d.glob("ob.ob.*rcgu.o"))
    wanted = "drop_in_place$LT$ob..Step$GT$"
    path, = [o for o in objs if wanted.encode() in o.read_bytes()]
    return extract(path, wanted)


def place(body, rows, addr=BASE, slot=SLOT):
    check(len(body) == END-BASE and len(rows) == len(FIELDS), "bounds")
    result = bytearray(body)
    for i, (off, row) in enumerate(zip(FIELDS, rows, strict=True)):
        check(row == dict(offset=off, kind=9, addend=-4, symbol="_rjem_sdallocx", width=4),
              "unexpected RELA")
        opcode = b"\xff\x25" if i == 4 else b"\xff\x15"
        check(body[off-2:off+4] == opcode + bytes(4), "GOTPCREL call or tail")
        struct.pack_into("<i",result,off,slot+row["addend"]-(addr+off))
    return bytes(result)


def validate(body, rows, target, slot=SLOT):
    check(place(body, rows, slot=slot) == target, "placed text mismatch")


def frames(im, addr, source, cie, fde):
    frame, = [r for r in eh_frame_records(im.blob)[1] if r["start"] == addr]
    check(frame["end"] == addr+len(source) and frame["lsda"] is None, "extent or LSDA")
    check(cie == read(im,frame["cie"],len(cie)) and len(cie)==24, "CIE")
    check(fde[8:12] == bytes(4) and u32(fde,12) == len(source) and fde[16]==0, "FDE")
    t = frame["fde"]
    data = read(im,t,4+u32(read(im,t,4),0))
    b = bytearray(fde)
    struct.pack_into("<Ii",b,4,t+4-frame["cie"],addr-t-8)
    check(len(b)-len(data) in (0,4) and b[4:]==data[4:]+bytes(len(b)-len(data)),
          "FDE after placement")
    return dict(positions=frame, cie=cie.hex(), fde=fde.hex(), placed=b.hex(), target=data.hex())


def callers(im):
    cap = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    hits = []
    for addr, site in [(0x5905CF0,0x5909953),(0x590DA50,0x59116B3)]:
        lo, hi = im.exact_fde(addr)
        insns = list(cap.disasm_lite(read(im,lo,hi-lo),lo))
        check(insns[-1][0]+insns[-1][1] == hi, "truncated caller")
        p, = [i for i, r in enumerate(insns) if r[2:] == ("call",hex(BASE))]
        check(insns[p][0]==site and insns[p-1][2:]==("lea","rdi, [rsp + 0xb00]"), "step pointer")
        hits.append(dict(engine=lo, site=site, load_and_call=read(im, site-8,13).hex()))
    # Independent allocator witness in the already-compared 648-byte fill cleanup.
    f=0x5B13310
    start,end=im.exact_fde(f)
    check(end-start==185,"fill drop")
    for off in (39,85,121,173):
        disp,=struct.unpack("<i",read(im,f+off,4))
        check(f+off+4+disp == SLOT, "fill drop slot")
    check(im.relative()[SLOT] == FREE, "allocator slot")
    check(im.exact_fde(FREE)[1]-FREE==165, "allocator FDE")
    return hits


def replay(im, source):
    """Only a synthetic stack, heap and an allocator trace. No captured execution."""
    def machine(raw):
        m=x.Machine(im, patches={BASE+i:b for i,b in enumerate(raw)})
        m.memory.statics[SLOT]=FREE
        m.freed=[]
        m.slots[FREE]=lambda s: s.freed.append((s.regs[x.RDI],s.regs[x.RSI],s.regs[x.RDX]))
        return m
    data=x.HEAP_BASE
    def case(m, e, f, a, b, c, d):
        m.freed.clear()
        m.memory.put_bytes(data,b"\xa5"*0x2b8)
        def word(off, v):
            m.memory.write(data+off,8,v)
        expect=[]
        def storage(off,cap,stride,live):
            ptr=data+0x1000+off*16
            word(off,cap)
            word(off+8,ptr)
            word(off+16,0)
            if live and 0<cap<LIMIT:
                expect.append((ptr,cap*stride,0))
        word(0,f)
        storage(0x288,e,1,True)
        for i,(outer,inner) in enumerate(((a,b),(c,d))):
            half=0x128*i
            word(half+0x38,2 if inner is None else i)
            storage(half+0xc0,outer,32,f<2)
            storage(half+0x60,5 if inner is None else inner,32,f<2 and inner is not None)
        m.run(BASE,{x.RDI:data})
        check(m.freed == expect,"wrong release order or size")
        return [(p-data,n,flags) for p,n,flags in m.freed]
    original=machine(b"")
    rebuilt=machine(source)
    cases=[]
    for args in itertools.product((LIMIT+27,LIMIT,LIMIT+26,0,6),(0,1,2),
                                  (LIMIT,0,1),(None,LIMIT,0,2),(LIMIT,0,3),(None,LIMIT,0,4)):
        expected=case(original,*args)
        check(case(rebuilt,*args)==expected,"source trace")
        cases.append([args,expected])
    check(len(cases)==2160, "cases")
    mutations=[]
    for a,r in sorted(original.cache.items()):
        if r.op!="jcc":
            continue
        off=a-BASE+int(read(im,a,1)==b"\x0f")
        bad=bytearray(source)
        bad[off]^=1
        changed=machine(bad)
        for n,(args, _) in enumerate(cases):
            try:
                case(changed,*args)
            except (x.Halt,ValueError):
                mutations.append([hex(a),n])
                break
        else:
            raise ValueError(f"blind branch {a:x}")
    check(len(mutations)==9, "branch count")
    return dict(cases=len(cases), freed=sum(len(v) for _,v in cases),
                digest=sha(json.dumps(cases,separators=(",",":"), sort_keys=True).encode()),
                sample=cases[::137], inverted=mutations, instructions=len(original.seen))


def shard(records):
    windows=[]
    for index,r in enumerate(records):
        evidence=f"{DIR}/{r['file']}"
        w=dict(id=f"node115-i3915-spotloop-{r['start']:x}",component="orderbook",target="node115",
               start=r["start"],end=r["end"],label=r["label"],
               source_kind="Independent Rust 1.95.0, two clean ThinLTO builds",
               target_body_sha256=r["target_body_sha256"],evidence=evidence,
               boundary_basis="Complete FDE, checked engine callers and whole STT_FUNC",
               source=dict(path=f"{DIR}/{r['binary']}",encoding="binary",offset=r["source_offset"],
                           length=r["end"]-r["start"],body_sha256=r["source_body_sha256"]),
               relocations=dict(path=evidence,pointer=["records",r["index"],"relocations"]))
        if "dependency" in r:
            w["dependency"]=r["dependency"]
        windows.append(w)
    return (json.dumps(dict(schema_version=1,windows=windows),indent=2, sort_keys=True)+"\n").encode()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    im=x.load_image(expected=TARGET)
    check(im.exact_fde(BASE) == (BASE, END), "step extent")
    print("RE-006 #3915 spot maker result, node #115",TARGET)
    print("python",sys.version.split()[0],"capstone",cs.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).rstrip())
    hits=callers(im)
    with tempfile.TemporaryDirectory(dir=os.environ.get("WORK",ROOT/"work")) as tmp:
        root=Path(tmp)
        first=build(root/"first")
        check(first==build(root/"second"),"repeat build changed")
        name,raw,rows,cie,fde=first
        bad=build(root/"control",16)[1]
        check(len(bad)!=len(raw),"16-unit mismatch")
    target=read(im,BASE,len(raw))
    frame=frames(im,BASE,raw,cie,fde)
    validate(raw,rows,target)
    placed=place(raw,rows)
    stats=compare(raw,target,rows)
    print("engine calls",*[hex(h["site"]) for h in hits],"sdallocx",hex(SLOT),"->",hex(FREE))
    print("16 units",len(bad),"one unit twice",len(raw),"raw",stats["raw_equal_bytes"],
          "RELA",len(rows),"placed",len(placed),"masked after placement 0")
    for i in range(len(raw)):
        changed=bytearray(raw)
        changed[i]^=1
        rejected(validate,changed,rows,target)
    for i in range(len(rows)):
        for key in ("offset","addend","kind"):
            copy=[dict(x) for x in rows]
            copy[i][key]+=1
            rejected(validate,raw,copy,target)
    rejected(validate,raw,rows[:-1],target)
    rejected(validate,raw,rows,target,SLOT+8)
    rejected(validate,raw[:-1],rows,target)
    print("corruption rejected",len(raw),"source flips",3*len(rows),"RELA edits, removal, wrong slot, truncation")
    traces=replay(im,placed)
    print("release cases",traces["cases"],"deallocations",traces["freed"],
          "instructions",traces["instructions"],"jumps rejected",len(traces["inverted"]))
    rec=dict(start=BASE,end=END,source_offset=0,label="Spot maker result cleanup, optional 648-byte fill and rejection",
             index=0,file=PACK.name,binary="release.bin",dependency="rust-core",source_symbol=name,
             source_body_sha256=sha(raw),target_body_sha256=sha(target),relocations=rows,
             stats=stats,placed=placed.hex(),frame=frame,callers=hits,trace=traces,
             other_build=dict(units=16,size=len(bad),sha256=sha(bad),object_bytes=bad.hex()))
    doc=dict(records=[rec],target=TARGET,allocator_slot=SLOT,allocator=FREE)
    files={PACK:(json.dumps(doc,indent=2, sort_keys=True)+"\n").encode(),HERE/"release.bin":raw,SHARD:shard([rec])}
    for path,data in files.items():
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes()==data,path.name+" drift")
    print("verified",*(p.name for p in files))


if __name__=="__main__":
    main()
