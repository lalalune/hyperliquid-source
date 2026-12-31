"""Trace the staking epoch row readers through both MessagePack entry points."""
from collections import defaultdict
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
link = runpy.run_path(str(ITEMS / "RE-008-staking-link-payloads-30a8750/verify.py"))
vis, lib, check, sha, compare, reference = (link[k] for k in
    ("vis", "lib", "check", "sha", "compare", "reference"))
ROOT = 0x4b876e0
READERS = {0x598a230: 0x136, 0x59b9df0: 0x1e4, 0x59b5dd0: 0x4f9}


def load(root):
    paths = vis["objects"](root/"release/deps", "alt_state_decode")
    check(len(paths) == 16, "use fresh directories")
    table = defaultdict(list)
    for path in paths:
        obj = vis["Obj"](path)
        for fn in obj.funcs:
            table[fn[0]].append((obj, fn))
    return table


def symbol(obj, sym):
    return sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")


def matches(t, va, fn):
    mask = {i for p,k,_,a in fn[2] if k in (2,4,9) for i in range(p,p+4)}
    return len(fn[1]) == t.fde.get(va,0)-va and all(
        i in mask or x == y for i,(x,y) in enumerate(zip(fn[1],t.read(va,len(fn[1])))))


def read(table, t, start):
    pair, = [(obj,fn) for name,values in table.items()
             if "CSigner" in name and "BTreeSet" in name and "any_inner" in name
             for obj,fn in values if matches(t,start,fn)]
    return pair


def edge(t, parent, obj, fn, off, dest):
    _, kind, sym, addend = next(r for r in fn[2] if r[0] == off)
    check(kind == 4 and addend == -4 and t.read(parent+off-1,1) == b"\xe8", "direct call")
    check(reference(t,parent,off) == dest and dest in t.fde, "call target")
    return symbol(obj,sym)


def path(t, base):
    table = load(base)
    out = []
    for va,dest,sites in [(0x4a844c0,0x49a92c0,[0x23c,0x604]), (0x49a92c0,ROOT,[0x209])]:
        obj,fn = read(table,t,va)
        _,child = read(table,t,dest)
        for off in sites:
            check(edge(t,va,obj,fn,off,dest) == child[0], "epoch callee")
        check(not vis["operand_check"](t,obj,fn,va)[1], "epoch operands")
        out.append([va,sha(fn[1]),sites,dest,sha(child[1])])
    return out


def run(t,node,frames,root):
    table = load(root)
    obj,fn = read(table,t,ROOT)
    branch = compare(t,node,frames[ROOT],obj,fn)
    pool = bytearray()
    records, windows = {}, []
    for va,off in READERS.items():
        name = edge(t,ROOT,obj,fn,off,va)
        (unit,reader), = table[name]
        result = compare(t,node,frames[va],unit,reader)
        result["caller_offset"] = off
        records[hex(va)] = result
        if va == 0x59b5dd0:
            continue
        name,raw,rel,_,_ = reader
        _,bad,text = vis["operand_check"](t,unit,reader,va)
        check(not bad and any(b"duplicate key" in s for s in text), "map diagnostic")
        calls = []
        for p,k,s,a in rel:
            check(a == -4, "RIP addend")
            field = reference(t,va,p)
            dst = t.rel[field] if k == 9 else field
            row = dict(offset=p, target=dst)
            if k == 9:
                row["slot"] = field
            if k == 2:
                row["data"] = t.read(dst,13).hex()
            else:
                n = symbol(unit,s)
                row["symbol"] = vis["demangle"]([n])[0]
                row["target_size"] = t.fde[dst]-dst if dst in t.fde else None
                row["object_sizes"] = sorted({len(g[1]) for _,g in table[n]})
                row["matching_objects"] = sorted({sha(g[1]) for _,g in table[n] if matches(t,dst,g)})
            calls.append(row)
        result["references"] = calls
        hits = {r["target"] for r in calls if r.get("matching_objects")}
        expected = {0x43bbe20,0x4891b10,0x5242510,0x594d180}
        expected.update([0x47a1da0,0x4a39620] if off == 0x136 else [0x4ae2b30])
        check(hits == expected, "matched helpers")
        check({r["target"] for r in calls if r.get("object_sizes") and
               not r["matching_objects"]} == {0x4db3a90,0x51dc470}, "open helpers")
        windows.append(dict(start=va,end=t.fde[va],component="foundation",dependency=None,
            symbol=vis["demangle"]([name])[0],offset=len(pool),body_sha256=sha(raw),
            target_body_sha256=result["target_sha256"],raw_equal_bytes=result["raw_equal"],
            operands=result["operands"],relocations=[dict(offset=p,type=k,addend=a) for p,k,_,a in rel]))
        pool.extend(raw)
    doc = dict(crate="alt_state_decode",target_sha256=vis["SHA"],windows=windows,
               windows_total=len(windows),bytes_total=len(pool),
               raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows))
    return doc,bytes(pool),dict(dispatch=branch,readers=records)


def main():
    a,b,old,base = map(Path,sys.argv[1:5])
    t,node = vis["Target"](),lib["Node"]()
    check(sha(t.raw) == lib["NODE"] == vis["SHA"], "node #115")
    frames = {f["start"]:f for f in lib["eh_frame_records"](t.raw)[1]}
    doc,pool,data = run(t,node,frames,a)
    check((doc,pool,data) == run(t,node,frames,b), "two builds")
    data["epoch"] = path(t,base)
    data["target_sha256"] = vis["SHA"]
    check(data["dispatch"]["raw_sha256"] == data["epoch"][-1][-1], "shared parent")
    data["control"] = []
    table = load(old)
    obj,fn = read(table,t,ROOT)
    for w in doc["windows"]:
        va = w["start"]
        name = edge(t,ROOT,obj,fn,READERS[va],va)
        (_,other), = table[name]
        check(len(other[1]) == w["end"]-va and not matches(t,va,other), "same-size control")
        p = 0x136 if va == 0x598a230 else 0xff
        control = other[1][p:p+10]
        target = t.read(va+p,10)
        check(control != target, "empty allocation")
        data["control"].append([va,p,sha(other[1]),control.hex(),target.hex()])
    files = {"bodies.bin":pool, "census.json":(json.dumps(doc,indent=1, sort_keys=True)+"\n").encode(),
             "records.json":(json.dumps(data,indent=1,sort_keys=True)+"\n").encode()}
    for name,raw in files.items():
        if sys.argv[5:] == ["--write"]:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("RE-008 #3928 staking epoch map #115",vis["SHA"])
    print("start length raw outside_fields fields LSDA")
    for r in [data["dispatch"],*data["readers"].values()]:
        f = r["frame"]
        print(hex(f["start"]),f["end"]-f["start"],r["raw_equal"],r["qualified"],
              len(r["fields"]),len(r["unwind"]["lsda"])//2)
    for va,p,h,source,target in data["control"]:
        print("control",hex(va),hex(p),source,target)
    print("Two builds agree. Truncation, shifts, opcode mutation and same-size controls rejected.")


if __name__ == "__main__":
    main()
