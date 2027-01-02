"""RE-001 #3929. Listener cancellation in node 115. Static replay only. MIT."""
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
CAP = ROOT / "RE-001-node115-connection-captures"
OUTER = ROOT / "RE-001-node115-outer-connection-drops"
sys.path.insert(0, str(CAP))
from check_captures import (Image, SHA, TARGET, sha, ELFFile, read, fields, ref_name,
                            dest, load_fdes, eh_frame_records, unwind, inv, CACHE_SHA,
                            CLEAN, RESUME)

BASE = "65089554f09c5abd344c69ab73c51bb62e74a744"
C, S, G, TRIPLE = 0x2a9dcd0, 0x2a93410, 0x5a3a360, 0x2aacdb0
T, H, GT, GH = 0x2abc7e0, 0x2ab7550, 0x5a52490, 0x5a4f0e0
A, B, READY, ENTRY = 0x64dfdc8, 0x64dfdb8, 0x64e71e0, 0x64dfe40
SLOTS = {A:0x5ce8da0, B:0x5ce86d0, READY:0x5cfe3a0, ENTRY:0x5ceafd0, CLEAN:0x1680cab}
SYMBOLS = {A:"9drop_slow", B:"9drop_slow", READY:"scheduled_io..Readiness",
           ENTRY:"TimerEntry", CLEAN:"panic_in_cleanup", RESUME:"_Unwind_Resume"}
KEYS = {C:"local..connection", S:"local..server", G:"gossip..server",
        TRIPLE:"$LP$local..server", H:"tokio..runtime..scheduler..Handle",
        T:"core..option..Option$LT$tokio..runtime..Timer"}
KEYS.update({GH:KEYS[H], GT:KEYS[T]})
LINKS = {TRIPLE:[S]*5+[RESUME,CLEAN], H:[A,B], GH:[A,B]}
for start, timer in [(C,T), (S,T), (G,GT)]:
    LINKS[start] = [A, READY, B, timer, CLEAN, timer, CLEAN, RESUME, CLEAN]
for timer, handle in [(T,H), (GT,GH)]:
    LINKS[timer] = [ENTRY, A, B, handle, RESUME, CLEAN]


TASK, LIMIT, SOCKET = 0x5a5c3f0, 0x5a50010, 0x5a51090
BIND, END, CLOSE, REG = 0x5a4b7b0, 0x4ee53c0, 0x64dfe78, 0x5a518e0
SEM, INNER, DATA, CLIENT = 0x64e21f8, 0x5a3dc70, 0x5a59fb0, 0x5a4c110
RPC_KEYS = {TASK:"rpc..start", LIMIT:"rpc..Limit", SOCKET:"rpc..socket..TcpListener"}
SLOTS[SEM] = 0x5ce88c0
SYMBOLS.update({SEM:"9drop_slow", END:"6socket10deregister", REG:"rpc..socket..Registration",
                BIND:"Value$LT$37_", G:"Value$LT$54_", INNER:"Value$LT$97_",
                DATA:"Value$LT$62_", CLIENT:"Value$LT$2_"})
LINKS.update({
    TASK:[BIND,G,END,CLOSE,REG,SEM,INNER,SEM,INNER,DATA,CLIENT,INNER,CLEAN,INNER,
          CLEAN,CLOSE,REG,CLEAN,SOCKET,LIMIT,LIMIT,DATA,CLIENT,RESUME,CLEAN],
    LIMIT:[SEM,INNER,INNER,RESUME,CLEAN],
    SOCKET:[END,CLOSE,REG,CLOSE,REG,RESUME,CLEAN],
})


def rpc_section(root,mode,key):
    obj = ELFFile(io.BytesIO((root/(mode+".o")).read_bytes()))
    fn, = [f for f in obj.get_section_by_name(".symtab").iter_symbols()
           if f["st_info"]["type"]=="STT_FUNC" and "drop_in_place$LT$"+key in f.name]
    s = obj.get_section(fn["st_shndx"])
    if not (s.name==".text."+fn.name and fn["st_value"]==0 and fn["st_size"]==s.data_size):
        raise AssertionError()
    return obj,s


def collect(root, mode):
    found = {}
    for path in sorted((root/mode).glob(f"{mode}.{mode}.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or "drop_in_place" not in sym.name:
                continue
            sec = obj.get_section(sym["st_shndx"])
            if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size):
                raise AssertionError()
            if not (sec.name == ".text." + sym.name and sym.name not in found):
                raise AssertionError()
            found[sym.name] = (obj, sec)

    def pick(key):
        prefix = "drop_in_place$LT$" + key.replace("local..", mode+"..")
        row, = [pair for name, pair in found.items() if prefix in name]
        return row
    return pick


def raw(obj, sec):
    return dict(symbol=sec.name[6:], source=sec.data().hex(),
                fields=[[o,k,ad,ref_name(obj,q)] for o,k,ad,q in fields(obj,sec)])


def compare(root, img, ends):
    frames = {x["start"]:dict(x, end=ends[x["start"]])
              for x in eh_frame_records(img.data)[1] if x["start"] in LINKS}
    variants = {mode:collect(root,mode) for mode in ("local","gossip","default","low")}
    sources = {a:variants["gossip" if a in (G,GT,GH) else "local"](key)
               for a,key in KEYS.items()}
    sources.update({a:rpc_section(root,"normal",key) for a,key in RPC_KEYS.items()})
    target = ELFFile(io.BytesIO(img.data))
    rela = target.get_section_by_name(".rela.dyn")
    imp, = [r for r in rela.iter_relocations() if r["r_offset"]==CLOSE]
    if not (imp["r_info_type"]==6 and imp["r_addend"]==0):
        raise AssertionError()
    if not (target.get_section(rela["sh_link"]).get_symbol(imp["r_info_sym"]).name=="close"):
        raise AssertionError()
    rows, bindings = {}, {}
    for a,(obj,sec) in sources.items():
        b = sec.data()
        t = read(img,a,ends[a]-a)
        if not (len(b) == len(t)):
            raise AssertionError()
        mask = set()
        row = raw(obj,sec)
        for ref,d in zip(row["fields"], LINKS[a], strict=True):
            o,k,add,name = ref
            if not (add == -4 and b[o:o+4] == bytes(4)):
                raise AssertionError()
            if not (bindings.setdefault(d,name) == name):
                raise AssertionError()
            if d==CLOSE:
                if not (k==9 and name=="close" and b[o-2:o]==bytes.fromhex("ff15")):
                    raise AssertionError()
            elif d in SLOTS:
                if not (k == 9 and b[o-2:o] in (b"\xff\x15",b"\xff\x25")):
                    raise AssertionError()
                if not (img.relative[d] == SLOTS[d] and SLOTS[d] in ends):
                    raise AssertionError()
                if not (SYMBOLS[d] in name):
                    raise AssertionError()
            else:
                if not (k == 4 and b[o-1] in (0xe8,0xe9)):
                    raise AssertionError()
                if d == RESUME:
                    if not (name == SYMBOLS[d] and img.within(d,".plt")):
                        raise AssertionError()
                else:
                    if not (d in ends):
                        raise AssertionError()
                    if d in SYMBOLS:
                        # rpc.rs uses a field stand-in for the separately compiled accept.
                        if not (SYMBOLS[d] in name):
                            raise AssertionError()
                    else:
                        if not (".text."+name == sources[d][1].name):
                            raise AssertionError()
            mask.update(range(o,o+4))
            ref.append(d)
        if not (len(mask) == 4*len(row["fields"])):
            raise AssertionError()

        def fixed(x):
            return len(x)==len(b) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def vector(x,va):
            return [dest(x,va,r[0]) for r in row["fields"]]

        def good(x):
            return fixed(x) and vector(x,a)==LINKS[a]

        if not (good(t) and not good(t[:-1]) and not good(t+b"\0")):
            raise AssertionError()
        for i,v in enumerate(t):
            if not (not good(t[:i]+bytes([v^1])+t[i+1:])):
                raise AssertionError()
        candidates = [p for p,e in ends.items() if e-p==len(t)]
        hits = [[p,*vector(x,p)] for p in candidates if fixed(x:=read(img,p,len(t)))]
        full = [h[0] for h in hits if h[1:]==LINKS[a]]
        if not (a in full):
            raise AssertionError()
        if a in (C,S,G,TRIPLE,TASK,T,GT):
            if not (full == [a]):
                raise AssertionError()
        if a in (S,G):
            if not ({h[0] for h in hits} == {S,G}):
                raise AssertionError()
            wrong = GT if a==S else T
            for o,_,_,_,d in row["fields"]:
                if d in (T,GT):
                    other = t[:o]+struct.pack("<i",wrong-(a+o+4))+t[o+4:]
                    if not (fixed(other) and not good(other)):
                        raise AssertionError()
        if a in (C,S):
            if not (not fixed(read(img,S if a==C else C,len(t)))):
                raise AssertionError()
        u = unwind(img,obj,sec,frames[a])
        row.update(start=a,end=ends[a],target=t.hex(),raw=sum(x==y for x,y in zip(t,b)),
                   fixed=len(t)-len(mask),same_size=len(candidates),hits=hits,full=full,unwind=u)
        rows[hex(a)] = row
        print(hex(a),len(b),"raw",row["raw"],"fixed",row["fixed"],"fields",len(row["fields"]),
              "LSDA",len(u["lsda_hex"])//2,"FDE fixed",u["same_fixed"],
              "fixed hits",len(hits),"bound",len(full),"of",len(candidates))
    if not (len(set(bindings.values())) == len(bindings)):
        raise AssertionError()
    short = raw(*rpc_section(root,"short",RPC_KEYS[TASK]))
    x = bytes.fromhex(short["source"])
    y = sources[TASK][1].data()
    if not (len(x)==len(y)):
        raise AssertionError()
    changed = [i for i,v in enumerate(x) if v!=y[i]]
    if not (changed == [41] and x[41]==0x24 and y[41]==0x25):
        raise AssertionError()
    print("short bind",len(x),"changed fixed offsets",changed)
    controls = {"short":short}
    for mode,key,size in [("default",T,210), ("low",C,321), ("low",S,321),
                          ("local",TRIPLE,103), ("default",C,313), ("default",S,313)]:
        tag = KEYS[key] if mode!="local" else "$u5b$local..server"
        obj,sec = variants[mode](tag)
        if not (sec.data_size == size):
            raise AssertionError()
        if not ((sec.data()==sources[key][1].data()) == (size==313)):
            raise AssertionError()
        controls[mode+"-"+hex(key)] = raw(obj,sec)
        print(mode,hex(key),size,"same object code" if size==313 else "unequal extent")
    return rows, controls


TABLES = {
    0x64478d8:(0x2a9e0f0,0x340,0x2ad5980),
    0x64478b8:(0x2a9fca0,0x340,0x2ad6560),
    0x6447210:(0x2a998b0,0x9a0,0x2afa140),
    0x64b8500:(0x5a5c3f0,0xa50,0x5a5e290),
}
NARROW, WIDE, THREE, RPC = 0x2afae20, 0x2cc02d0, 0x2cde180, 0x5a5e290
CALLERS = {
    C:{0x2a9e0f0:1,0x2a9fca0:1,0x2ad5980:2,0x2ad6560:2},
    S:{0x2a998b0:5,TRIPLE:5,0x2afa140:5},
    G:{0x5a5c3f0:1,RPC:2},
    NARROW:{0x2ad5980:1,0x2ad6560:1},
    WIDE:{THREE:9}, TRIPLE:{0x2afa140:1}, THREE:{0x2afa140:1},
}


def routes(img,ends,reg):
    if not (sha(inv.CACHE.read_bytes()) == CACHE_SHA):
        raise AssertionError()
    loc = img.locations()
    wanted = set(CALLERS).union(*CALLERS.values())
    edges, paths, slots = defaultdict(list), defaultdict(list), defaultdict(list)
    for p,d in img.relative.items():
        if d in wanted:
            slots[d].append(p)
    for p,(drop,size,poll) in TABLES.items():
        if not (slots[drop]==[p] and slots[poll]==[p+24]):
            raise AssertionError()
        if not (read(img,p+8,16)==struct.pack("<QQ",size,8)):
            raise AssertionError()
        if not (p+8 not in img.relative and p+16 not in img.relative):
            raise AssertionError()
    if not (not (set(CALLERS) & set(slots))):
        raise AssertionError()
    with inv.CACHE.open() as f:
        if not (json.loads(next(f))==[SHA,"5.0.7"]):
            raise AssertionError()
        for line,(a,e) in zip(f,ends.items(),strict=True):
            start,end,_,refs = json.loads(line)
            if not ((a,e)==(start,end)):
                raise AssertionError()
            for off,kind,d in refs:
                if d in CALLERS:
                    site = a+off
                    b = read(img,site,5)
                    if not (kind in ("call","jump") and b[0]==(232 if kind=="call" else 233)):
                        raise AssertionError()
                    if not (dest(b,site,1)==d):
                        raise AssertionError()
                    edges[d].append([a,site,b.hex()])
                if a in wanted and d in loc:
                    path = loc[d]
                    if path.startswith(("node/","net_utils/","base/")):
                        line,col = struct.unpack("<II",read(img,d+16,8))
                        paths[a].append([a+off,d,path,line,col])
    for d,expected in CALLERS.items():
        if not (Counter(x[0] for x in edges[d]) == Counter(expected)):
            raise AssertionError()
    for a,file in [(0x2ad5980,"connections"),(0x2ad6560,"connections"),
                   (0x2afa140,"consensus/server"),(THREE,"consensus/server"),(RPC,"gossip_rpc")]:
        if not ("node/src/"+file+".rs" in {x[2] for x in paths[a]}):
            raise AssertionError()
    decoder = Cs(CS_ARCH_X86,CS_MODE_64)
    def decode(a):
        instructions = list(decoder.disasm(read(img,a,ends[a]-a),a))
        if not (sum(i.size for i in instructions)==ends[a]-a):
            raise AssertionError()
        return instructions

    joins = {}
    for a,d,base in [(NARROW,C,0),(WIDE,S,0),(RPC,G,0x890)]:
        if not ({"net_utils/src/tcp/tcp_listener.rs","node/src/node_port.rs"} <= {x[2] for x in paths[a]}):
            raise AssertionError()
        tags = [0xc9,0x198,0x190,0x118,0x188,0x180] if d==C else [0xe8,0x1b8,0x1b0,0x138,0x1a8,0x1a0]
        poll,drop = decode(a),decode(d)
        checks = []
        for n,off in enumerate(tags):
            regname = "rbx" if n or base else "rsi"
            load, = [i for i in poll if i.mnemonic=="movzx" and
                     i.op_str==f"eax, byte ptr [{regname} + {base+off:#x}]"]
            op = "cmp" if n else "movzx"
            args = f"byte ptr [rbx + {off:#x}], 3" if n else f"eax, byte ptr [rdi + {off:#x}]"
            test, = [i for i in drop if i.mnemonic==op and i.op_str==args]
            checks.append([off,load.address,load.bytes.hex(),test.address,test.bytes.hex()])
        joins[hex(a)] = dict(drop=d,base=base,checks=checks)
    for site,va,off in [(0x2a9e112,C,0x198),(0x2a9fcc2,C,0x198),(0x5a5c43e,G,0x890)]:
        if not (read(img,site-7,7)==bytes.fromhex("488dbb")+struct.pack("<I",off)):
            raise AssertionError()
        if not (any(pc==site for _,pc,_ in edges[va])):
            raise AssertionError()
    # Tie each 448-byte element to its actual label and tag initialization.
    labels = []
    for idx,(pc,va,text) in enumerate([
            (0x2afab50,0x6061ec,"consensus external tx"),
            (0x2afab77,0x606201,"consensus network"),
            (0x2afab9e,0x606212,"consensus rpc"),
            (0x5a6004f,0x93ab56,"gossip rpc")]):
        a = RPC if idx==3 else 0x2afa140
        base = 0x890 if idx==3 else 0x430+448*idx
        tag = base+0xe8
        regname = ["rdi","rcx","rcx","rax"][idx]
        ops = {i.address:i for i in decode(a)}
        init = pc+25 if idx!=3 else 0x5a60074
        if not (ops[pc].mnemonic=="lea" and ops[pc].op_str.startswith(regname+", [rip ")):
            raise AssertionError()
        if not (dest(ops[pc].bytes,pc,3)==va and read(img,va,len(text))==text.encode()):
            raise AssertionError()
        expected = {pc+7:f"qword ptr [rbx + {base+8:#x}], {regname}",
                    pc+14:f"qword ptr [rbx + {base+16:#x}], {len(text):#x}",
                    init:f"byte ptr [rbx + {tag:#x}], 0"}
        for pos,args in expected.items():
            if not (ops[pos].mnemonic=="mov" and ops[pos].op_str==args):
                raise AssertionError()
        if idx<3:
            for first in (0x2a998d7,0x2afa39d):
                call = first+12*idx
                if not (read(img,call-7,7)==bytes.fromhex("488dbb")+struct.pack("<I",base)):
                    raise AssertionError()
                if not (any(site==call for _,site,_ in edges[S])):
                    raise AssertionError()
        labels.append([a,base,tag,pc,va,text,read(img,pc,init+7-pc).hex()])
    if not (read(img,0x2afa32b,7)==bytes.fromhex("488dbb30040000")):
        raise AssertionError()
    if not (any(site==0x2afa332 for _,site,_ in edges[TRIPLE])):
        raise AssertionError()
    print("listener labels",[(hex(r[1]),r[5]) for r in labels])
    members = {}
    for a in sorted(wanted | set(LINKS) | set(SLOTS.values()) | {BIND,END,REG,INNER,DATA,CLIENT}):
        w = reg.get(a,{})
        members[hex(a)] = [a,ends[a],w.get("id"),w.get("dependency") or w.get("component"),inv.status(w)]
    print("direct calls and tails", {hex(a):len(edges[a]) for a in CALLERS},
          "tables",len(TABLES),"tag pairs",sum(len(j["checks"]) for j in joins.values()))
    return dict(members=members,labels=labels,edges=edges,tables=TABLES,locations=paths,joins=joins,slots=SLOTS,close_import=CLOSE)


def review(root,img,ends,registry):
    # Reproduce the earlier roster before extending it. Keep its historical
    # comparison labels distinct from the later registry allocation.
    import gzip
    import check_captures as prev
    old = (CAP/"records.json").read_bytes()
    outer = (OUTER/"records.json").read_bytes()
    if not (sha(old)=="fefa5b37ab3ced9945bc6a2377f47dbfb7617fea3b2c9f4149e0b3175153f1c6"):
        raise AssertionError()
    if not (sha(outer)=="68c4de8212ab156889b7846228a291dcfe811865a4886a8c2bae2f4b7251308a"):
        raise AssertionError()
    prior = json.loads(old)["review"]
    data = gzip.decompress((prev.HB/"members.tsv.gzip").read_bytes())
    members = {int(x["start"],16):x for x in csv.DictReader(data.decode().splitlines(),delimiter="\t")}
    inv.BASE = prev.BASE
    reg,_ = inv.registry(img,ends)
    if not (prev.inventory(root,ends,members,prior,reg)==prior["tsv_sha256"]):
        raise AssertionError()
    inv.BASE = BASE
    for a in (0x2a9e0f0,0x2a9fca0):
        if not (members[a]["comparison"]=="open" and hex(a) in json.loads(outer)["windows"]):
            raise AssertionError()
        members[a].update(comparison="reloc",window=OUTER.name+"/records.json")
    if not (members[TRIPLE]["component"]=="consensus" and registry[TRIPLE]["component"]=="consensus"):
        raise AssertionError()
    if not (all(registry[a]["dependency"]=="rust-core" and a not in members for a in (T,H,GT,GH,LIMIT,SOCKET))):
        raise AssertionError()
    added = Counter()
    for a,group,basis in [(C,"node-runtime","connections"), (S,"consensus","server triple"),
                          (G,"node-runtime","gossip_rpc"), (TASK,"node-runtime","gossip outer drop")]:
        if not (a not in members and a not in registry):
            raise AssertionError()
        added[group] += ends[a]-a
        members[a] = dict(start=hex(a),end=hex(ends[a]),component=group,basis=basis,
                          comparison="reloc",window="RE-001-node115-accept-cancellation/records.json")
    if not (not members.keys() & {NARROW,WIDE,RPC,0x2a998b0}):
        raise AssertionError()
    if not (len(members)==10070):
        raise AssertionError()
    out = io.StringIO()
    w = csv.writer(out, delimiter="\t", lineterminator="\n")
    w.writerow(["start","end","component","basis","review_status","window_or_packet",
                "snapshot_id","snapshot_owner","snapshot_status"])
    totals = {}
    last = 0
    for a,x in sorted(members.items()):
        if not (a>=last and int(x["end"],16)==ends[a]):
            raise AssertionError()
        last = ends[a]
        r = registry.get(a,{})
        w.writerow([x[k] for k in ("start","end","component","basis","comparison","window")]
                   +[r.get("id","-"),r.get("dependency") or r.get("component","-"),inv.status(r)])
    for group in sorted(prior["components"]):
        starts = [a for a,x in members.items() if x["component"]==group]
        counts = Counter(members[a]["comparison"] for a in starts)
        baseline = prior["components"][group]
        before = Counter(json.loads(outer)["review"]["comparisons"] if group=="node-runtime"
                         else baseline["comparisons"])
        extra = {"node-runtime":3,"consensus":1}.get(group,0)
        if not (counts==before+Counter(reloc=extra)):
            raise AssertionError()
        total = sum(ends[a]-a for a in starts)
        if not (total==baseline["bytes"]+added[group]):
            raise AssertionError()
        totals[group] = dict(intervals=len(starts),bytes=total,comparisons=counts)
        print(group,len(starts),total,sorted(counts.items()))
    body = out.getvalue().encode()
    (root/"members.tsv").write_bytes(body)
    return dict(components=totals,previous=prior["tsv_sha256"],tsv_sha256=sha(body))


def run(root):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print("node 115",SHA,"registry",BASE)
    ends = dict(load_fdes(img.data))
    windows,controls = compare(root,img,ends)
    if not (all(x["unwind"]["same_fixed"] for x in windows.values())):
        raise AssertionError()
    inv.BASE = BASE
    reg,_ = inv.registry(img,ends)
    graph = routes(img,ends,reg)
    inventory = review(root,img,ends,reg)
    result = dict(target=SHA,snapshot=BASE,windows=windows,controls=controls,
                  routes=graph,review=inventory)
    return json.dumps(result,indent=2,sort_keys=True)+"\n"


if __name__=="__main__":
    if not (__debug__):
        raise AssertionError()
    result = run(Path(sys.argv[1]))
    path = HERE/"records.json"
    if sys.argv[2:]==["--write"]:
        path.write_text(result)
    else:
        if not (result==path.read_text()):
            raise AssertionError()
