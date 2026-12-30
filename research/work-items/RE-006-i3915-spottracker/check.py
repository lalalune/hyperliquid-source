"""RE-006 #3915. Shared order book registration in both #115 spot engines."""
from pathlib import Path
import argparse
import re
import hashlib
import shutil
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
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import replay as matching

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x434ddd0
END = BASE + 537
PACK = HERE / "records.json"
SHARD = ROOT / "research/byte-windows/ob-spottracker.json"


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


def shard(records):
    windows=[]
    for index,r in enumerate(records):
        evidence=f"{DIR}/{r['file']}"
        w=dict(id=f"node115-i3915-spottracker-{r['start']:x}",component="orderbook",target="node115",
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
    return (json.dumps(dict(schema_version=1,windows=windows),indent=2)+"\n").encode()


def build(d, boundary):
    """Work only in a scratch copy. No edits to the repository's vendor tree."""
    d.mkdir()
    for name in ("Cargo.lock","tracker.rs"):
        shutil.copy(HERE/name,d)
    spec=(HERE/"Cargo.toml").read_text(encoding="utf-8")
    lib=ROOT/"src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1"
    rel="../../../"+lib.relative_to(ROOT).as_posix()
    check(spec.count(rel)==1,"vendor patch path")
    (d/"Cargo.toml").write_text(spec.replace(rel,"indexmap-2.7.1")
                               .replace("../../../src/",str(ROOT/"src")+"/"), encoding="utf-8")
    temp=d/"indexmap-2.7.1"
    shutil.copytree(lib,temp)
    edits=[]
    def edit(filename, before, after):
        path=temp/"src"/filename
        data=path.read_text(encoding="utf-8")
        check(data.count(before)==1,filename+" source drift")
        path.write_text(data.replace(before,after), encoding="utf-8")
        edits.append(dict(path=filename,before=before,after=after))
    # Preserve the calls at +0xad and the one-row swap_remove fast paths.
    edit("map/core/entry.rs","    pub fn or_default(self)",
         "    #[inline(never)]\n    pub fn or_default(self)")
    edit("map/core.rs","    pub(crate) fn pop(&mut self)",
         "    #[inline(always)]\n    pub(crate) fn pop(&mut self)")
    edit("map/core.rs","#[inline]\nfn erase_index(","#[inline(never)]\nfn erase_index(")
    # Expose the crate's existing hash operation for the target-only ABI.
    edit("lib.rs","struct HashValue(usize)", "pub struct HashValue(pub usize)")
    edit("map.rs","pub(crate) fn hash<Q:", "pub fn hash<Q:")
    flags=["--cfg","target_boundary"] if boundary else []
    subprocess.run(["cargo","+1.95.0","rustc","--target-dir",d/"target","--quiet",
                    "--release","--offline","--locked","-j2","--",
                    "-Csave-temps","-Crelocation-model=static",*flags],cwd=d,check=True)
    objects=[]
    for obj in (d/"target/release/deps").glob("*spot_tracker_probe.*rcgu.o"):
        with obj.open("rb") as f:
            if ELFFile(f).get_section_by_name(".text.register_client") is not None:
                objects.append(obj)
    obj,=objects
    return (*extract(obj,"register_client"),edits)


def replay(im, code, scratch):
    class State(matching.World):
        def __init__(self, body):
            super().__init__(im)
            self.empty_ctrl=0x5f7170
            self.use(body)
        def step(self, row):
            if row.va==BASE+429:
                p=self.regs[x.RSP]+0x38
                tag=self.u(p+8,4)
                check(tag in (0,1),"reverse result tag")
                self.reverse.append(self.q(p+16) if tag else None)
            return super().step(row)
        def use(self, body):
            self.patches={BASE+i:b for i,b in enumerate(body)}
            self.cache={a:r for a,r in self.cache.items() if not BASE<=a<END}
            self.seen.clear()
            self.reverse=[]
        def create(self):
            addr=self.zero(0x48)
            self.index_map(addr)
            return addr
        def insert(self, tracker, user, oid, client):
            key=user.to_bytes(20,'big')
            name=client.to_bytes(16,'big')
            u=self.new(20,key)
            c=self.new(16,name)
            result=self.call(BASE,(tracker,u,oid,c))
            check(self.b(u,20)==key and self.b(c,16)==name,"mutated key")
            return result
        def pairs(self, tracker):
            state={}
            for t in self.index_rows(tracker,0xa0):
                owner=int.from_bytes(self.b(t+0x88,20),'big')
                check(owner not in state,"duplicate owner")
                state[owner]=tuple([(self.q(b+24),int.from_bytes(self.b(b,16),'big')) for b in
                                    self.index_rows(t+off,32)] for off in (0,0x38))
            return state

    def digest(v):
        return sha(json.dumps(v,separators=(',',':')).encode())

    def scenario(w):
        calls=[]
        def run(t,u,n,c):
            before=w.pairs(t).get(u,([],[]))
            identical=(n,c) in before[0]
            displaced=next((key for key,v in before[1] if v==c),None)
            length=len(w.reverse)
            w.insert(t,u,n,c)
            check(w.reverse[length:]==([] if identical else [displaced]),"reverse helper result")
            got=w.pairs(t)
            calls.append(((u,n,c),got))
            return got
        t=w.create()
        hi=(1<<64)-1
        plan=[(0,0,0),(0,0,0),(0,0,1),(0,1,1),(0,1,1),
              (0,0,0),(0,2,2),(0,3,3),(0,4,4),(0,1,3),
              (0,hi,(1<<128)-1),((1<<160)-1,hi,(1<<128)-1)]
        plan.extend((u,(i*99^u)&hi,(i*81+u)<<88) for u in range(6) for i in range(16))
        plan.extend((u,(i*99^u)&hi,(((i+13)&15)*81+u)<<88) for i in range(16) for u in range(6))
        # The specification here tracks a partial bijection only. Compare both
        # dense row orders too by running each sequence twice in the interpreter.
        model={}
        for u,n,c in plan:
            got=run(t,u,n,c)
            expected=model.setdefault(u,set())
            expected.difference_update({(a,b) for a,b in expected if a==n or b==c})
            expected.add((n,c))
            check(got.keys()==model.keys(),"owners")
            for user,ways in got.items():
                for pairs in ways:
                    check(len(pairs)==len(model[user]) and set(pairs)==model[user],"wrong pair")
        # Place an independent, valid but unrelated reverse map in an owner's
        # slot. The two halves remain valid IndexMaps while the pair invariant
        # is broken deliberately. This reaches both one-row key mismatches.
        for alternate, new, result in [
            (None,     (1,12), ([(1,12)],[(1,12)])),
            ((4,14),   (1,12), ([(1,12)],[(4,14),(1,12)])),
            ((4,12),   (1,12), ([(1,12)],[(1,12)])),
            ((1,12),   (1,12), ([],[(1,12)])),
            ((4,14),   (1,11), ([(1,11)],[(4,14)])),
        ]:
            left=w.create()
            run(left,0,1,11)
            slot=w.q(left+8)+0x38
            if alternate is None:
                w.index_map(slot)
            else:
                right=w.create()
                run(right,0,*alternate)
                donor=w.q(right+8)+0x38
                tmp=w.b(slot,0x48)
                w.memory.put_bytes(slot,w.b(donor,0x48))
                w.memory.put_bytes(donor,tmp)
            check(run(left,0,*new)[0]==result,"stale pair")
        return calls
    reference=State(b'')
    rebuilt=State(code)
    want=scenario(reference)
    actual=scenario(rebuilt)
    check(rebuilt.reverse==reference.reverse,"reverse insert values")
    native(scratch,want[:204])
    check(want==actual,"ordered map replay")
    hit=sorted(a for a in reference.seen if BASE<=a<END)
    trace=dict(calls=len(want),first=want[:10],stale=want[-14:],
               ordered_pairs_sha256=digest(want),executed=hit,
               reverse_insertions=len(reference.reverse),
               displaced=sum(v is not None for v in reference.reverse),
               helpers=sorted(reference.real.hit))
    mutations=[]
    for a in hit:
        if reference.cache[a].op!="jcc":continue
        off=a-BASE+int(code[a-BASE]==15)
        bad=bytearray(code); bad[off]^=1
        rebuilt.use(bad)
        try:
            got=scenario(rebuilt)
            check(got==want,"wrong row order")
        except (x.Halt,ValueError,OverflowError,KeyError,AssertionError,IndexError) as exc:
            mutations.append([hex(a),type(exc).__name__])
        else:
            raise ValueError(f"blind control {a:x}")
    trace.update(inverted=mutations)
    return trace

def native(scratch, cases):
    def format_row(op, state):
        user,oid,c=op
        raw=user.to_bytes(20,"big").hex(" ")
        rows="|".join("".join(f"{x}-{y}," for x,y in half) for half in state[user])
        return f"{raw} {oid} {c} {rows}\n"
    data=scratch/"cases.txt"
    data.write_text("".join(format_row(*v) for v in cases), encoding="utf-8")
    subprocess.run(["cargo","+1.95.0","test","--quiet","--offline","--locked",
                    "-j2","--target-dir",scratch/"native","--","--include-ignored","--test-threads=1"],
                   env=dict(os.environ,TRACKER_TRACE=str(data)),cwd=HERE,
                   stdout=subprocess.PIPE,check=True)


# Each association describes a call we can verify independently of linking.
BINDINGS = [
    (38,  "4hash17",              0x4717440),
    (96,  "4find17",              0x3ee6880),
    (174, "10or_default17",       0x4717d30),
    (207, "11insert_full17",      0x3ecec50),
    (330, "11erase_index17",      0x3ec5d20),
    (354, "4hash17",              0x47175b0),
    (373, "16swap_remove_full17", 0x3ed5820),
    (393, "4hash17",              0x47175b0),
    (425, "cloid_insert",         0x3ecb840),
    (492, "11erase_index17",      0x3ec5d20),
    (518, "16swap_remove_full17", 0x3ed3cb0),
]


def place(body, rows, bindings=BINDINGS):
    check(len(body)==537 and len(rows)==len(bindings)==11,"text size or RELA count")
    result=bytearray(body)
    associated={}
    for row,(off,name,callee) in zip(rows,bindings):
        check(row["offset"]==off and row["kind"]==4 and row["width"]==4
              and row["addend"]==-4 and name in row["symbol"],"PLT32 ownership")
        check(body[off-1:off+4]==b"\xe8"+bytes(4),"call rel32")
        check(associated.setdefault(row["symbol"],callee)==callee,"different referent")
        struct.pack_into("<i", result,off,callee+row["addend"]-(BASE+off))
    check(len(associated)==9,"unique referents")
    return bytes(result)


def validate(body, rows, target, bindings=BINDINGS):
    check(place(body,rows,bindings)==target,"placed bytes")


def references(im, target):
    dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    ins=list(dis.disasm_lite(target,BASE))
    check(len(ins)==141 and ins[-1][0]+ins[-1][1]==END,"tracker decoding")
    check([(p+1-BASE, int(op,16)) for p,n,m,op in ins if m=="call"]==
          [(off,addr) for off,_,addr in BINDINGS],"target calls")
    check(sum(m.startswith("j") and m!="jmp" for _,_,m,_ in ins)==10,"conditions")
    check((BASE+429,5,"cmp","dword ptr [rsp + 0x40], 1") in ins,"old-oid tag")
    helpers=[]
    for addr in sorted(set(v[2] for v in BINDINGS)):
        a,b=im.exact_fde(addr)
        helpers.append(dict(start=a,end=b,body=sha(read(im,a,b-a))))
    slot=0x64e5a88
    check(im.relative()[slot]==BASE,"tracker slot")
    callers=[]
    for engine,site in [(0x5901dd0,0x590401c),(0x5905cf0,0x5908287),
                        (0x5909b30,0x590bd7c),(0x590da50,0x590ffe7)]:
        a,b=im.exact_fde(engine)
        raw=read(im,site,6)
        check(a<=site<b-6 and raw[:2]==b"\xff\x15" and
              site+6+struct.unpack_from("<i",raw,2)[0]==slot,"caller")
        callers.append(dict(engine=a,site=site,raw=raw.hex(),slot=slot))
    return helpers,callers


def comparable(data):
    """Keep all RELA metadata and the alias pattern across both compiler profiles."""
    doc = json.loads(data)
    record, = doc["records"]
    aliases = {}
    for table in (record["relocations"], record["control"]["relocations"]):
        for reloc in table:
            name = reloc["symbol"]
            match = re.fullmatch(r"((?:\.text\.)?_ZN.+17h)[0-9a-f]{16}E(\.llvm\.[0-9]+)?", name)
            if match is None:
                continue  # Compare exported ABI names verbatim.
            # Path-dependent crate disambiguators and internal LLVM module IDs
            # may vary. Never equate distinct symbols, including generic instances.
            reloc["symbol"] = [match[1], bool(match[2]), aliases.setdefault(name, len(aliases))]
    return doc


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    im=x.load_image(expected=TARGET)
    check(im.exact_fde(BASE)==(BASE,END),"tracker extent")
    print("RE-006 #3915 client tracker #115",TARGET)
    print("python",sys.version.split()[0],"capstone",cs.__version__)
    print(subprocess.check_output(["rustc","+1.95.0","-vV"],text=True).rstrip())
    target=read(im,BASE,END-BASE)
    helpers,callers=references(im,target)
    with tempfile.TemporaryDirectory(dir=os.environ.get("WORK",ROOT/"work")) as tmp:
        root=Path(tmp)
        first=build(root/"first",True)
        again=build(root/"repeat",True)
        check(first==again,"repeat build changed")
        name,raw,rows,cie,fde,edits=first
        normal=build(root/"control",False)
        check(len(normal[1])==len(raw) and
              [i for i,(a,b) in enumerate(zip(normal[1],raw)) if a!=b]==[429,433,434],
              "default ABI control")
        frame=frames(im,BASE,raw,cie,fde)
        validate(raw,rows,target)
        placed=place(raw,rows)
        stats=compare(raw,target,rows)
        print("engines",*[hex(h["site"]) for h in callers],"unique helpers",len(helpers))
        print("normal insert",len(normal[1]),"observed ABI twice",len(raw),"raw",stats["raw_equal_bytes"],
              "RELA",len(rows),"placed",len(placed),"masked after placement 0")
        traces=replay(im,placed,root)
    check(all(helper["start"] in traces["helpers"] for helper in helpers),"unreached callee")
    check((traces["calls"], traces["reverse_insertions"], traces["displaced"]) ==
          (218,214,22),"reverse-map paths")
    for i in range(len(raw)):
        changed=bytearray(raw)
        changed[i]^=1
        rejected(validate,changed,rows,target)
    for i in range(len(rows)):
        for key in ("offset","addend","kind","width"):
            copy=[dict(x) for x in rows]
            copy[i][key]+=1
            rejected(validate,raw,copy,target)
        copy=list(BINDINGS)
        off,tag,val=copy[i]
        copy[i]=(off,tag,val+1)
        rejected(validate,raw,rows,target,copy)
    rejected(validate,raw,rows[:-1],target)
    rejected(validate,raw[:-1],rows,target)
    print("corruption rejected",len(raw),"source flips",4*len(rows),"RELA edits",
          len(rows),"wrong callees, removal and truncation")
    check(len(traces["executed"])==141 and len(traces["inverted"])==10,"coverage")
    print("target vs placed",traces["calls"],"including 14 stale-test operations",
          "instructions",len(traces["executed"]),"jumps rejected",len(traces["inverted"]))
    print("prehashed reverse calls",traces["reverse_insertions"],"old ids",traces["displaced"])
    print("four native tests with unmodified dependencies, both map orders vs 204 target inserts")
    rec=dict(start=BASE,end=END,source_offset=0,label="Per-user client and order id registration with two-way replacement",
             index=0,file=PACK.name,binary="tracker.bin",source_symbol=name,
             source_body_sha256=sha(raw),target_body_sha256=sha(target),relocations=rows,
             stats=stats,placed=placed.hex(),frame=frame,callers=callers,trace=traces,
             control=dict(size=len(normal[1]),sha256=sha(normal[1]),object_bytes=normal[1].hex(),
                          relocations=normal[2]))
    doc=dict(records=[rec],target=TARGET,bindings=BINDINGS,helpers=helpers,scratch_edits=edits)
    files={PACK:(json.dumps(doc,indent=2)+"\n").encode(),HERE/"tracker.bin":raw,SHARD:shard([rec])}
    for path,data in files.items():
        if args.write:
            path.write_bytes(data)
        stored=path.read_bytes()
        if path == PACK:
            check(comparable(stored)==comparable(data), path.name+" drift")
        else:
            check(stored==data, path.name+" drift")
    print("verified",*(p.name for p in files))


if __name__=="__main__":
    main()
