"""RE-001 #3929. Connection table removal. Static ELF only. MIT."""
import csv
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-001-node115-client-value-drops")
import compare_values as v
from compare_chain import ELFFile, io

REMOVE, TREE, SEARCH, SHIFT = 0x4ddc860, 0x51d6870, 0x57fbe10, 0x580ef70
CONVERT, TAKE, LEAF = 0x5b92c40, 0x4d30420, 0x4d27b00
DROP, SECOND, TAIL = 0x4df68c0, 0x4de74b0, 0x4dfe2f0
COPY, MOVE = 0x64df508, 0x64df568
PANIC, HANDLE = 0x64df730, 0x64df498
NODE, ENTRY, TEXT = 0x649a528, 0x64a36d0, 0x913418
ITER, GUARD, INTO, RESERVE = 0x51e4520, 0x51bb160, 0x5255090, 0x5963a10
C, U = v.CLEAN, v.RESUME
ALT, ALT_SECOND, ALT_TAIL = 0x4c324b0,0x4c29a20,0x4c35270
LEFT, RIGHT, FMT = 0x4c91c20,0x4c9ba10,0x64df6b8
literals = {TEXT:33,0x913599:142,0x913439:40,0x9133db:61,0x913627:42}
locations = {NODE:(618,9),ENTRY:(614,42),0x649a648:(1491,9),0x649a540:(1876,5),
             0x649a510:(1360,31),0x649a660:(1414,9)}
links = {
    LEAF:[MOVE,COPY,MOVE,MOVE,COPY,COPY,MOVE,COPY,COPY,v.FREE,0x649a648,0x913599,
          LEFT,RIGHT,COPY,v.FREE,MOVE,COPY,COPY,MOVE,COPY,COPY,LEFT,RIGHT,0x913439,
          0x649a540,PANIC,0x9133db,0x649a510,FMT,0x649a660,0x913627,PANIC,ALT,U,C],
    ALT:[v.CLOSE,v.FIRST,v.COUNT,ALT_SECOND,ALT_TAIL,v.FIRST,v.COUNT,ALT_SECOND,
         C,C,C,ALT_TAIL,U,C],
    ALT_SECOND:v.outer, ALT_TAIL:v.end,
    REMOVE:[TREE,SEARCH,COPY,SHIFT,COPY,CONVERT,v.owners.TREE,COPY,DROP,U,C],
    TREE:[TAKE,COPY,v.FREE,COPY,COPY,ENTRY,v.NONE,TEXT,NODE,PANIC,v.TREE,U,C],
    SEARCH:[], SHIFT:[MOVE]*9, TAKE:[LEAF,COPY,COPY,LEAF,COPY],
    CONVERT:[HANDLE,v.MALLOC,COPY,ITER,ITER,v.TREE,ITER,RESERVE,INTO,C,INTO,C,
             GUARD,C,v.VEC2,INTO,U,C],
    DROP:[v.CLOSE,v.FIRST,v.COUNT,SECOND,TAIL,v.FIRST,v.COUNT,SECOND,C,C,C,TAIL,U,C],
    SECOND:v.outer, TAIL:v.end,
}
tokens = {ALT:"map..Value", ALT_SECOND:"map..Counted", ALT_TAIL:"map..Tail",
          LEFT:"bulk_steal_left",RIGHT:"bulk_steal_right",FMT:"panic_fmt",REMOVE:"L1Map", TREE:"BTreeMap", SHIFT:"9wrap_copy", SEARCH:"16binary_search_by",
          TAKE:"18remove_kv_tracking", LEAF:"14remove_leaf_kv", CONVERT:"9from_iter",
          v.owners.TREE:"BTreeMap", v.TREE:"map..Value", DROP:"map..Value", ITER:"10dying_next",
          GUARD:"DropGuard", INTO:"IntoIter", RESERVE:"21do_reserve_and_handle",
          v.VEC2:"vec..Vec", PANIC:"9panicking5panic", HANDLE:"12handle_error",
          COPY:"memcpy", MOVE:"memmove", SECOND:"map..Counted", TAIL:"map..Tail",
          v.FIRST:"9drop_slow", v.COUNT:"9drop_slow", v.NEXT:"9drop_slow", **{
              k:v.TOKENS[k] for k in (v.FREE,C,U,v.MALLOC,v.NONE,v.CLOSE,v.STOP,v.ITER)}}
slots = {k:v.SLOTS[k] for k in (v.FREE,C,v.MALLOC,v.NONE,v.FIRST,v.COUNT,v.NEXT)}
slots.update({FMT:0x1680e80,HANDLE:0x141e264,PANIC:0x1680e60})


def objects(path):
    result = {}
    for file in sorted(path.glob("map.map.*rcgu.o")):
        obj = v.load(file)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"]=="SHN_UNDEF" or sym["st_info"]["type"] not in ("STT_FUNC","STT_OBJECT"):
                continue
            if sym.name.startswith("anon.") or any(t in sym.name for t in tokens.values()):
                if sym.name in result:
                    continue
                result[sym.name] = obj, sym, obj.get_section(sym["st_shndx"])
    return result


def data(img, items, obj, name, d):
    if d == v.BLOCK:
        src, _, sec = items[name]
        return v.location(img, {name: (src, sec)}, name, d)
    if name.startswith("."):
        sec = obj.get_section_by_name(name)
        offset,size = 0,sec.data_size
    else:
        obj,sym,sec = items[name]
        offset,size = sym["st_value"],sym["st_size"]
    n = literals.get(d,24)
    b = v.read(img,d,n)
    if not (size==n and sec.data()[offset:offset+n]==b):
        raise AssertionError()
    if d in literals:
        return [d,b.hex()]
    r, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    if not ((r["r_offset"],r["r_info_type"])==(offset,1)):
        raise AssertionError()
    at = r["r_addend"]
    if not (at == (97 if d in (v.P, v.Q) else 0)):
        raise AssertionError()
    s = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    size,line,col = struct.unpack_from("<QII",b,8)
    file = obj.get_section(s["st_shndx"]).data()[s["st_value"]+at:s["st_value"]+at+size]
    if not (file==v.read(img,img.relative[d],size)):
        raise AssertionError()
    leaf = file.split(b"/btree/")[-1]
    if not (leaf==({ENTRY:b"map/entry.rs",v.P:b"navigate.rs",v.Q:b"navigate.rs"}.get(d,b"node.rs")) and (line,col)==locations[d]):
        raise AssertionError()
    return [d,b.hex(),img.relative[d],file.decode(),line,col]


def compare(img, ends, frames, items, obj, sec, a, names):
    b = sec.data()
    row = v.raw(obj,sec)
    if not (sec.name==".text."+row["symbol"]):
        raise AssertionError()
    t = v.read(img,a,ends[a]-a)
    if not (len(t)==len(b)):
        raise AssertionError()
    mask, refs = set(), []
    for (o,k,ad,n),d in zip(row["fields"],links[a],strict=True):
        if not (ad==-4 and b[o:o+4]==bytes(4)):
            raise AssertionError()
        if d in literals or d in locations:
            if not (k==2 and b[o-2]==0x8d):
                raise AssertionError()
            refs.append(data(img,items,obj,n,d))
        else:
            if not (tokens[d] in n and names.setdefault(d,n)==n):
                raise AssertionError()
            if d in slots or d in (COPY,MOVE):
                if not (k==9):
                    raise AssertionError()
                if not (b[o-2:o] in (b"\xff\x15",b"\xff\x25") or (b[o-2]==0x8b and b[o-1]&0xc7==5)):
                    raise AssertionError()
            else:
                if not (k==4 and b[o-1] in (232,233)):
                    raise AssertionError()
                if not (img.within(d,".plt") if d==U else d in ends):
                    raise AssertionError()
        mask.update(range(o,o+4))
    if not (len(mask)==len(links[a])*4):
        raise AssertionError()

    def fixed(x):
        return len(x)==len(b) and all(i in mask or w==x[i] for i,w in enumerate(b))

    def vector(x,p):
        return [v.dest(x,p,o) for o,*_ in row["fields"]]

    def valid(x):
        return fixed(x) and vector(x,a)==links[a]

    if not (valid(t) and not valid(t[:-1]) and not valid(t+b"\0")):
        raise AssertionError()
    for i,w in enumerate(t):
        if not (not valid(t[:i]+bytes([w^1])+t[i+1:])):
            raise AssertionError()
    same = [p for p,e in ends.items() if e-p==len(t)]
    hits = [[p,*vector(x,p)] for p in same if fixed(x:=v.read(img,p,len(t)))]
    bound = [p for p,*vec in hits if vec==links[a]]
    if not (a in bound):
        raise AssertionError()
    u = v.unwind(img,obj,sec,frames[a])
    row.update(start=a,end=ends[a],target=t.hex(),links=links[a],literals=refs,
               fixed_hits=hits,bound=bound,same_size=len(same),unwind=u,
               raw=sum(w==z for w,z in zip(b,t)),fixed=len(t)-len(mask))
    print(hex(a),len(t),row["raw"],row["fixed"],len(links[a]),len(hits),len(bound),
          len(u["lsda_hex"])//2,u["same_fixed"])
    return row


def callers(img, ends):
    if not (v.sha(v.inv.CACHE.read_bytes())==v.CACHE_SHA):
        raise AssertionError()
    sites = {p:[] for p in (REMOVE,TREE,CONVERT,DROP,SECOND,TAIL,ALT,ALT_SECOND,ALT_TAIL)}
    with v.inv.CACHE.open() as f:
        if not (json.loads(next(f))==[v.SHA,"5.0.7"]):
            raise AssertionError()
        for (a,e),line in zip(ends.items(),f,strict=True):
            p,q,_,refs = json.loads(line)
            if not ((p,q)==(a,e)):
                raise AssertionError()
            for o,k,d in refs:
                if d in sites:
                    b = v.read(img,p+o,5)
                    if not (k in ("call","jump") and v.dest(b,p+o,1)==d):
                        raise AssertionError()
                    sites[d].append([p,e,p+o,b.hex()])
    if not ([(p,pc) for p,_,pc,_ in sites[REMOVE]]==[(0x5a63100,0x5a63e59),(0x5a6e1e0,0x5a6f59a)]):
        raise AssertionError()
    for d,refs in sites.items():
        print("incoming",hex(d),len(refs),[hex(r[0]) for r in refs])
    return sites


def inventory(ends, sites, rows):
    review = v.HERE.parent/"RE-001-node115-consensus-read-drop/review.tsv"
    if not (v.sha(review.read_bytes())=="746a977d33a77427606be7f7ad321098847c24ab3ea1e42991d7df7828152b97"):
        raise AssertionError()
    old = v.HERE/"members.tsv"
    if not (v.sha(old.read_bytes())=="5c85737d596d7b8834124d709c9839d0e2af6e1e41222fd6c305d6c36fd2a937"):
        raise AssertionError()
    with review.open() as f:
        values = {int(r["start"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with old.open() as f:
        held = {int(r["start"],16) for r in csv.DictReader(f,delimiter="\t")
                if r["prior_review"]=="hold-consensus"}
    if not (len(held)==6 and not held.intersection(links)):
        raise AssertionError()
    if not (values.keys() & links.keys()=={SECOND,TAIL,ALT_SECOND,ALT_TAIL}):
        raise AssertionError()
    for child,parent in [(SECOND,DROP),(TAIL,DROP),(DROP,REMOVE),(ALT_SECOND,ALT),
                         (ALT_TAIL,ALT),(ALT,LEAF),(TREE,REMOVE),(CONVERT,REMOVE)]:
        if not ({r[0] for r in sites[child]}=={parent}):
            raise AssertionError()
    for caller,*_ in sites[REMOVE]:
        if not (values[caller]["component"]=="node-runtime"):
            raise AssertionError()
    held.update(values.keys() & links.keys())
    for a in held:
        r = values.pop(a)
        if not (r["component"]=="consensus" and r["status"]=="reloc"):
            raise AssertionError()
    values[REMOVE] = dict(component="foundation",status="reloc",end=hex(ends[REMOVE]))
    limit = 0
    for a in sorted(values):
        if not (a>=limit and ends[a]==int(values[a]["end"],16)):
            raise AssertionError()
        limit = ends[a]
    for component in sorted({r["component"] for r in values.values()}):
        members = [a for a,r in values.items() if r["component"]==component]
        print(component,len(members),sum(ends[a]-a for a in members),
              sorted(Counter(values[a]["status"] for a in members).items()))
    print("review",len(values),sum(ends[a]-a for a in values),
          sorted(Counter(r["status"] for r in values.values()).items()))
    result = []
    for a in sorted(links):
        role = ("foundation" if a==REMOVE else "hold-consensus" if a in held else
                "drop-glue" if a in (DROP,ALT) else "rust-alloc")
        parents = {r[0] for r in sites.get(a,[])} | {p for p,l in links.items() if a in l}
        if not (parents):
            raise AssertionError()
        result.append([hex(a),hex(ends[a]),role,"raw" if a==SEARCH else "reloc",
                       rows[hex(a)]["raw"],rows[hex(a)]["fixed"],",".join(map(hex,sorted(parents)))])
    return result


def main(root):
    if not (__debug__):
        raise AssertionError()
    img = v.Image(v.TARGET.read_bytes())
    if not (v.sha(img.data)==v.SHA):
        raise AssertionError()
    src = Path("src/node115-base/src/l1_map.rs")
    if not (v.sha(src.read_bytes())=="078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf"):
        raise AssertionError()
    print("node 115",v.SHA)
    ends = dict(v.load_fdes(img.data))
    if not (all(img.relative[d]==p and p in ends for d,p in slots.items())):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(img.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    for d in (COPY,MOVE):
        r, = [x for x in dyn.iter_relocations() if x["r_offset"]==d]
        if not (r["r_info_type"]==6 and r["r_addend"]==0):
            raise AssertionError()
        if not (elf.get_section(dyn["sh_link"]).get_symbol(r["r_info_sym"]).name==tokens[d]):
            raise AssertionError()
    frames = {r["start"]:dict(r,end=ends[r["start"]]) for r in v.eh_frame_records(img.data)[1]
              if r["start"] in links}
    items = objects(root/"map")
    names, rows = {}, {}
    names[REMOVE], = [n for n in items if "L1Map" in n and "6remove17" in n]
    print("start bytes raw fixed fields hits bound LSDA same_fixed_FDE")
    for a in (REMOVE,TREE,CONVERT,SEARCH,SHIFT,TAKE,LEAF,DROP,SECOND,TAIL,ALT,ALT_SECOND,ALT_TAIL):
        obj,sym,sec = items[names[a]]
        if a in (ALT,ALT_SECOND,ALT_TAIL):
            # Local names repeat across CGUs. Follow the caller in the leaf object.
            obj = items[names[LEAF]][0]
            sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
                    if s.name==names[a] and s["st_shndx"]!="SHN_UNDEF"]
            sec = obj.get_section(sym["st_shndx"])
        if not (sym["st_info"]["type"]=="STT_FUNC" and sym["st_value"]==0):
            raise AssertionError()
        if not (sym["st_size"]==sec.data_size and sec.name==".text."+names[a]):
            raise AssertionError()
        rows[hex(a)] = compare(img,ends,frames,items,obj,sec,a,names)
    for a in links:
        u = rows[hex(a)]["unwind"]
        if a==LEAF:
            if not (bytes.fromhex(u["source_hex"])[21:]==bytes.fromhex(u["target_hex"])[21:]+bytes(4)):
                raise AssertionError()
        else:
            if not (u["same_fixed"]):
                raise AssertionError()
    if not (names[DROP]==names[v.TREE]):
        raise AssertionError()
    if not (names[ALT]!=names[DROP]):
        raise AssertionError()
    if not (rows[hex(DROP)]["bound"]==[DROP] and rows[hex(ALT)]["bound"]==[ALT]):
        raise AssertionError()
    if not (rows[hex(REMOVE)]["bound"]==[REMOVE]):
        raise AssertionError()
    for a in (TREE,REMOVE,CONVERT):
        if not (names[DROP] in [n for _,_,_,n in rows[hex(a)]["fields"]]):
            raise AssertionError()
    other = objects(root/"default")
    obj,sym,sec = other[names[REMOVE]]
    negative = v.raw(obj,sec)
    if not (sec.data_size==sym["st_size"]==776):
        raise AssertionError()
    print("default inline threshold",sec.data_size)
    sites = callers(img,ends)
    print("totals",len(rows),sum(ends[a]-a for a in links),sum(r["raw"] for r in rows.values()),
          sum(r["fixed"] for r in rows.values()),sum(map(len,links.values())))
    members = inventory(ends,sites,rows)
    return dict(members=members,target=v.SHA,slots=slots,imports={COPY:"memcpy",MOVE:"memmove"},
                windows=rows,sites=sites,default=negative)


if __name__=="__main__":
    evidence = main(Path(sys.argv[1]))
    table = "start\tend\trole\tstatus\traw_bytes\tfixed_bytes\tcaller_examples\n"
    table += "".join("\t".join(map(str,row))+"\n" for row in evidence.pop("members"))
    result = json.dumps(evidence,sort_keys=True,indent=2)+"\n"
    if sys.argv[2:]==["--write"]:
        (HERE/"members.tsv").write_text(table)
        (HERE/"records.json").write_text(result)
    else:
        if not ((HERE/"members.tsv").read_text()==table):
            raise AssertionError()
        if not ((HERE/"records.json").read_text()==result):
            raise AssertionError()
