"""Compare the live/slow ABCI diagnostic references and their monomorphizations."""
import csv
from proof import (
    ArgumentParser, HERE, ROOT, LocalData, Path, Target, compare, extracted,
    json, mutations, operands, os, require, sha, struct, subprocess,
)
from links import edges

class Object(LocalData):
    def function(self, name):
        idx, pos, n = self.named[name]
        require(self.secs[idx]["name"] == ".text."+name and pos == 0 and n == self.secs[idx]["size"],
                "full function section")
        entries = struct.iter_unpack("<IBBHQQ", self.read(self.symtab))
        require(any((info & 15) == 2 and section == idx and v == 0 and size == n
                    for _,info,_,section,v,size in entries), "function symbol")
        fields = []
        strings = self.read(self.links(self.symtab)[0])
        for i,s in enumerate(self.secs):
            if s["type"] != 4 or self.links(i) != (self.symtab,idx):
                continue
            for off,info,add in struct.iter_unpack("<QQq",self.read(i)):
                kind = info & 0xffffffff
                o,_,_,refidx,_,_ = self.symbols[info >> 32]
                ref = strings[o:strings.index(0,o)].decode() if o else self.secs[refidx]["name"]
                require(kind in (2,4,9) and add in (-4,-5) and off+4<=n, name)
                fields.append((dict(offset=off,kind=kind,width=4,addend=add),ref.removeprefix(".text.")))
        return name,self.read(idx),fields

    def value(self,name):
        i,v,n = self.named[name]
        return self.read(i)[v:v+n]


# Rows pair the bindings recovered from the two writer tables. Each source
# wrapper is selected by its RELA to a particular inner formatter.
SITES = {
    "message": (0x2600610, 0x582a220),
    "directory": (0x2600890, 0x5829ea0),
    "text": (0x2600690, 0x5829ba0),
    "integer": (0x2600210, 0x5829da0),
    "list": (0x2600790, 0x5829ca0),
    "duration": (0x2600490, 0x5829d20),
    "quoted": (0x2d48220, 0x4f0d8d0),
    "quoted_text": (0x24a7460, 0x5615af0),
    "quoted_integer": (0x24a6610, 0x5615db0),
    "quoted_list": (0x22f3b70, 0x5b08870),
    "quoted_duration": (0x2772a90, 0x5615f60),
    "write_char": (0x25f79f0, 0x57d66c0),
    "write_fmt": (0x25f7d20, 0x57d6880),
    "string": (0x2b7bf20, 0x37be6f0, 0x2cefcb0, 0x59dbfb0),
}
WRITERS = (0x6433888, 0x64b0ec0)


def diagnostic_references(t):
    # The old range inventory is an address seed only. Decode its actual
    # callers again to avoid counting unreferenced lookalikes.
    ranges = HERE.parent / "RE-009-node115-abci-checkpoint-execution/ranges.tsv"
    with ranges.open() as src:
        starts = [int(r["start"],16) for r in csv.DictReader(src,delimiter="\t")
                  if r["diagnostic_role"] != "-"]
    require(len(starts) == 41, "diagnostic inventory")
    refs = {a:[] for k in ("message","directory","text","integer","list","duration","string")
            for a in SITES[k]}
    for start in starts:
        b = t.body(start)
        for insn,addr in operands(t.disassemble(start,b),start,start+len(b)).values():
            if addr in refs:
                require(insn.mnemonic == "lea", hex(addr))
                refs[addr].append([start,insn.address])
    require(all(refs.values()), "missing ABCI reference")
    return refs


def build(out, project):
    out.mkdir(parents=True,exist_ok=True)
    cmd = ["rustc", "--edition=2024", "--crate-type", "bin", "-Csave-temps", "-Copt-level=3",
           "-Clto=thin", "-Ccodegen-units=1", "-Coverflow-checks=yes",
           str((HERE/(project+".rs")).relative_to(ROOT)), "--out-dir", str(out)]
    print(*cmd,flush=True)
    subprocess.run(cmd,check=True,cwd=ROOT,env={**os.environ,"RUSTUP_TOOLCHAIN":"1.95.0"})


def select(out, checkpoint):
    path, = sorted(out.glob("values.values.*.rcgu.o"))
    imported, = sorted(out.glob("values.core-*.rcgu.o"))
    obj = Object(path.read_bytes())
    core = Object(imported.read_bytes())
    funcs = [obj.function(s) for s in obj.named if s.startswith("_")
             and any(t in s for t in ("..Quoted$", "LimitedDisplay", "6StringNt", "LimitedWriter",
                                     "5Write9write_fmt", "5Write10write_char"))]
    def one(match):
        candidate, = [r for r in funcs if match(*r)]
        return obj,*candidate
    base, checkpoint_obj = extracted(checkpoint)
    sources = {}
    for role,addr in [("directory",0x41ca800),("message",0x41ca900),("quoted",0x44dbc00),
                      ("write_fmt",0x41c6cf0),("write_char",0x41c6bb0)]:
        k,b,f = base[addr]
        sources[role] = checkpoint_obj,k,b,[(r,n) for r,n,_ in f]
    sources["string"] = one(lambda k,b,f: "6StringNt" in k)
    for role,length in [("text",19),("integer",421),("list",514),("duration",575)]:
        inner = one(lambda k,b,f: "..Quoted$" in k and len(b)==length)
        sources["quoted_"+role] = inner
        sources[role] = one(lambda k,b,f: "LimitedDisplay" in k and f[0][1] == inner[1])
    writers = {obj: [one(lambda k,b,f: token in k)[1] for token in
                     ("LimitedWriter", "5Write10write_char", "5Write9write_fmt")],
               checkpoint_obj: [base[a][0] for a in (0x14cd3b0,0x41c6bb0,0x41c6cf0)]}
    # Both separate crates must independently reproduce all three methods.
    for va,token in [(0x14cd3b0,"LimitedWriter"),(0x41c6bb0,"5Write10write_char"),
                     (0x41c6cf0,"5Write9write_fmt")]:
        _,_,body,fields = one(lambda k,b,f: token in k)
        require(base[va][1] == body and [r for r,_ in fields] == [r for r,_,_ in base[va][2]],token)
    return sources,writers,core


def select_live(out, checkpoint):
    obj, = sorted(out.glob("duration.duration.*.rcgu.o"))
    imported, = sorted(out.glob("duration.core-*.rcgu.o"))
    local = Object(obj.read_bytes())
    core = Object(imported.read_bytes())

    def one(token):
        name, = [k for k in local.named if k.startswith("_") and token in k]
        return local, *local.function(name)

    sources = {role:one(token) for role,token in [
        ("duration","LimitedDisplay"), ("quoted_duration","duration..Field"),
        ("seconds","duration..Seconds")]}
    writers = {local:[one(token)[1] for token in
                      ("LimitedWriter","5Write10write_char","5Write9write_fmt")]}
    base,_ = extracted(checkpoint)
    for va,key in zip((0x14cd3b0,0x41c6bb0,0x41c6cf0), writers[local], strict=True):
        _,body,fields = local.function(key)
        require(base[va][1] == body and [r for r,_ in fields] == [r for r,_,_ in base[va][2]],key)
    return sources,writers,core


def audit(t, out, checkpoint, live=False):
    if live:
        sources,writers,core = select_live(out,checkpoint)
        bindings = {"duration":(0x2600490,), "quoted_duration":(0x2772a90,), "seconds":(0x24a7ad0,)}
    else:
        sources,writers,core = select(out,checkpoint)
        bindings = SITES
    references = diagnostic_references(t)
    rows,blob = [],bytearray()
    symbols = {va:sources[role][1] for role,sites in bindings.items() for va in sites}
    if not live:
        symbols[0x1688720] = sources["message"][3][0][1]
    for role,sites in bindings.items():
        obj,key,b,fields = sources[role]
        offset = len(blob)
        blob.extend(b)
        rel = [r for r,_ in fields]
        for va in sites:
            native = t.body(va)
            end = va + len(native)
            insns = t.disassemble(va,native)
            decoded = operands(insns,va,end)
            rec = dict(role=role,start=va,end=end,target_body_sha256=sha(native),symbol=key,
                       source_offset=offset,source_length=len(b),source_body_sha256=sha(b),
                       relocations=rel,diagnostic_references=references.get(va,[]))
            rows.append(rec)
            if len(native)!=len(b):
                require(not live and va in (0x2772a90,0x22f3b70,0x5b08870),"unanticipated mismatch")
                rec.update(comparison=dict(status="unmatched-extent",relocation_qualified=False),
                           source_symbols=[n for _,n in fields],
                           target_operands=[(i.address,a,t.relative.get(a,a)) for i,a in decoded.values()])
                print(hex(va),role,"unmatched",len(native),len(b))
                continue
            diff = compare(b,native,rel)
            print(hex(va),role,len(b),"raw equal",diff["raw_equal_bytes"],"fields",len(rel),flush=True)
            require(diff["relocation_qualified"] and list(decoded)==[r["offset"] for r in rel],role)
            if fields:
                mutations(t,va,b,native,rel)
            else:
                require(b==native and not compare(b,native[:-1]+bytes([native[-1]^1]),[])
                        ["relocation_qualified"],"raw control")
            links = []
            for r,name in fields:
                off = r["offset"]
                ins,addr = decoded[off]
                # A trailing predicate byte on cmpltsd puts the PC five
                # bytes after the displacement starts. Keep the byte intact.
                require(va+off+r["width"] <= ins.address+ins.size and
                        r["addend"] == va+off-ins.address-ins.size, "RELA addend")
                dest = t.relative.get(addr,addr)
                link = dict(offset=off,source_symbol=name,instruction=ins.address,effective_va=addr)
                if addr in WRITERS:
                    j = WRITERS.index(addr)
                    methods = (0x14cd3b0,SITES["write_char"][j],SITES["write_fmt"][j])
                    link["table"] = obj.vtable(t,name,dict(zip(methods,writers[obj])),addr,methods)
                elif dest in t.fdes:
                    if dest in symbols:
                        require(symbols[dest]==name, (role,name))
                    else:
                        token = {0x167fa70:"Formatter3pad",0x167e9d0:"pad_integral",
                                 0x1680500:"fmt5write",0x1689750:"Debug3fmt",
                                 0x167c040:"decimal_common_shortest",0x167bc20:"decimal_common_exact",
                                 0x167c360:"exponential_common_shortest"}[dest]
                        require(token in name, name)
                    link.update(target=dest,target_fde_sha256=sha(t.body(dest)))
                elif name.startswith("anon."):
                    raw = core.value(name)
                    require(raw and t.read(addr,len(raw)) == raw, name)
                    link["data"] = raw.hex()
                    if addr==0x64078f8:
                        link["unresolved_table_methods"] = [t.relative[addr+i] for i in (24,32,40)]
                elif name.startswith(".LCPI"):
                    idx,pos,_ = obj.named[name]
                    size = 16 if ins.mnemonic=="movapd" else 8
                    raw = obj.read(idx)[pos:pos+size]
                    require(t.read(addr,size)==raw, name)
                    link["data"] = raw.hex()
                else:
                    raw = {0x43b857:b"\xc0\0",0x5f2605:b"[...]",0x9365e2:b"[...]",
                           0x458ea8:b"Duration"}[addr]
                    obj.constant(name,raw)
                    require(t.read(addr,len(raw))==raw,name)
                    link["data"] = raw.hex()
                links.append(link)
            rec.update(comparison=diff,links=links)
    return bytes(blob),dict(target_sha256=sha(t.data),records=rows)


if __name__=="__main__":
    parser = ArgumentParser()
    parser.add_argument("--target-dir",type=Path,default=ROOT/"work/abci-evm-identity")
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    out = args.target_dir.resolve()
    target = Target()
    for project,prefix in (("values","paired"),("duration","live")):
        build(out/project,project)
        bodies,result = audit(target,out/project,out,live=project=="duration")
        for path,data in [(HERE/(prefix+".bin"),bodies),
                          (HERE/(prefix+".json"),(json.dumps(result,indent=2)+"\n").encode())]:
            if args.write and not path.exists():
                path.write_bytes(data)
            require(path.read_bytes()==data,str(path))
            print(path.name,sha(data))
