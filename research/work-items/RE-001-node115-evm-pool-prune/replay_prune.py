"""RE-001 #3929. Static node #115 EVM pool nonce pruning."""
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/evm-pool-prune"
sys.path.insert(0, str(HERE.parent/"RE-001-node115-evm-pool-queue"))
from replay_queue import (base, closure, compare, resolve, sha, insertion, ELFFile, Image,
                          eh_frame_records, load, upsert_windows, FP, CORE, COPY, RESUME, FREE)

REV = "c4898211e5a91753f8175161261137a5c96d13eb"
ALLOC = insertion.prior["ALLOC"]
PRUNE, FILTER, ITER, GUARD = 0x42114e0, 0x3d5d320, 0x3d63560, 0x3d56b90
NEXT, ENTRY, REMOVE, OWNED = 0x3905690, 0x3cd2170, 0x3f1a2e0, 0x4230dc0
TX, OTHER = 0x3d59810, 0x3d85960
MOVE, EXPECT, CLEAN = 0x64df568, 0x64df770, 0x64df4c0
TABLE, MESSAGE, LOCATION = 0x7bd9c0, 0x7c624d, 0x647dc88
SLOTS = {0x64e6e68:PRUNE, FREE:0x635de30, EXPECT:0x1680bd0, CLEAN:0x1680cab}
DEST = {
    PRUNE:[NEXT,ENTRY,FILTER,OTHER,FREE,REMOVE,OTHER,FREE,FREE,NEXT,MESSAGE,LOCATION,
           EXPECT,OTHER,FREE,CLEAN,OTHER,FREE,CLEAN,OWNED,RESUME,CLEAN],
    FILTER:[MOVE,COPY,TABLE,TX,TX,ITER,TX,GUARD,ITER,RESUME,CLEAN,CLEAN],
    ITER:[TX,FREE,TX,FREE,RESUME,CLEAN],
    GUARD:[TX,FREE,TX,FREE,RESUME,CLEAN],
}
NAMES = {TX:insertion.NAMES[insertion.DROP], OTHER:insertion.NAMES[insertion.DROP],
         EXPECT:"expect_failed", CLEAN:"panic_in_cleanup", FREE:"_rjem_sdallocx",
         COPY:"memcpy", MOVE:"memmove", RESUME:"_Unwind_Resume"}
LABEL = {PRUNE:"EVM pool prune by inclusive per-address nonce limit",
         FILTER:"alloc from_iter_in_place for EVM pool nonces above limit",
         ITER:"alloc Vec IntoIter drop for remaining EVM pool items",
         GUARD:"core drop_in_place for EVM pool in-place collection guard"}


def objects(label):
    hashes, funcs, data = {}, {}, {}
    for path in sorted((WORK/label).glob("tip.tip*.o")):
        obj = base.Obj(path)
        hashes[path.name] = sha(path.read_bytes())
        for f in obj.funcs:
            if not (f[0] not in funcs):
                raise AssertionError()
            funcs[f[0]] = obj,f
        for s in obj.st.iter_symbols():
            if s.name.startswith("anon.") and isinstance(s["st_shndx"],int):
                data[s.name] = obj,s
    if not (len(hashes) == (1 if label in ("guard","repeat") else 8)):
        raise AssertionError()
    return hashes, funcs, data


def names(obj,fn):
    return [s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
            for x,k,s,d in fn[2]]


def select(functions, single):
    selected = {PRUNE:functions["prune"]}
    for a in (PRUNE,FILTER):
        for name,b in zip(names(*selected[a]),DEST[a],strict=True):
            if b in NAMES or b in (MESSAGE,LOCATION,TABLE):
                continue
            if not (selected.setdefault(b,functions[name]) == functions[name]):
                raise AssertionError()
    for a,part in [(NEXT,"dying_next"),(ENTRY,"5entry17"),(REMOVE,"remove_entry"),
                   (FILTER,"from_iter_in_place"),(ITER,"into_iter..IntoIter"),
                   (GUARD,"InPlaceDstDataSrcBufDrop"),(OWNED,"tip..Owned")]:
        if not (part in selected[a][1][0]):
            raise AssertionError()
    separate = single[selected[GUARD][1][0].split(".llvm.")[0]]
    return selected,separate


def constants(t,data,obj,s,b):
    if b == TABLE:
        expected = struct.pack("<5Q",128,120,136,152,136)
        if not (s["st_value"] == 0 and obj.bytes(s["st_shndx"]) == t.read(b,40) == expected):
            raise AssertionError()
        if not (not obj.relocs.get(s["st_shndx"]) and t.read(b+8,40) != expected):
            raise AssertionError()
        return dict(raw=expected.hex())
    owner,sym = data[s.name]
    j = sym["st_shndx"]
    src = owner.bytes(j)
    if not (not sym["st_value"]):
        raise AssertionError()
    if b == MESSAGE:
        if not (src == t.read(b,20) == b"Out of bounds access"):
            raise AssertionError()
        return dict(raw=src.hex())
    if not (b == LOCATION and src == struct.pack("<QQII",0,45,157,64)):
        raise AssertionError()
    if not (list(owner.relocs[j]) == [0]):
        raise AssertionError()
    k,ref,d = owner.relocs[j][0]
    if not (k == 1 and d == ref["st_value"] == 0):
        raise AssertionError()
    path = owner.bytes(ref["st_shndx"])[:45]
    if not (path == b"probe/../../../src/node115-base/src/l1_map.rs"):
        raise AssertionError()
    if not (t.rel[b] == 0x4402cd and t.read(t.rel[b],24) == b"base/src/l1_map/entry.rs"):
        raise AssertionError()
    if not (t.read(b,24) == struct.pack("<QQII",0,24,64,17)):
        raise AssertionError()
    return dict(raw=t.read(b,24).hex(),source=src.hex(),source_path=path.decode(),
                path="base/src/l1_map/entry.rs",equal=False)


def check(t,image,frames,selected,a,pair,data,tables):
    obj,fn = pair
    if not (compare(t,a,pair)["result"] == "qualified"):
        raise AssertionError()
    n = len(fn[1])
    if not (n == t.fde[a]-a and a+1 not in t.fde):
        raise AssertionError()
    raw = t.read(a,n)
    if not ([x for x in t.bylen[n] if t.read(x,n)==raw] == [a]):
        raise AssertionError()
    with open(obj.sections[fn[3]].stream.name,"rb") as f:
        cfi = insertion.prior["leaves"]["unwind"](ELFFile(f),image,frames[a],fn[0])
    left,right = (bytes.fromhex(cfi[k]) for k in ("source_fde","target_fde"))
    short,long = sorted((left[21:],right[21:]),key=len)
    if not (left[12:17] == right[12:17] and long in (short,short+bytes(4))):
        raise AssertionError()
    fields = base.rows_for(fn)
    bindings = []
    for field,(x,k,s,d),b,name in zip(fields,fn[2],DEST[a],names(obj,fn),strict=True):
        if not (x == field["offset"] and d == -4 and resolve(t,a+x) == b):
            raise AssertionError()
        if not (fn[1][x:x+4] == bytes(4)):
            raise AssertionError()
        if b in (TABLE,MESSAGE,LOCATION):
            if not (k == 2):
                raise AssertionError()
            tables[hex(b)] = constants(t,data,obj,s,b)
        else:
            if not (k == (9 if b in SLOTS or b in (COPY,MOVE) else 4)):
                raise AssertionError()
            if b in NAMES:
                if not (NAMES[b] in name):
                    raise AssertionError()
            else:
                if not (name == selected[b][1][0]):
                    raise AssertionError()
        bindings.append([x,name,hex(b)])
    accepted = insertion.prior["leaves"]["accepted"]
    if not (accepted(a,fn[1],raw,bindings) and not accepted(a,fn[1],raw[:-1],bindings)):
        raise AssertionError()
    if not (not accepted(a,fn[1],t.read(a+1,n),bindings)):
        raise AssertionError()
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accepted(a,fn[1],bad,bindings)):
            raise AssertionError()
    metrics = base.byte_progress.compare(fn[1],raw,fields)
    print(hex(a),metrics["raw_equal_bytes"],"raw",metrics["non_relocation_bytes"],"fixed",n,"total")
    return dict(start=a,end=t.fde[a],symbol=fn[0],target=raw.hex(),target_sha256=sha(raw),
                source_body_sha256=sha(fn[1]),bindings=bindings,relocations=fields,unwind=cfi,**metrics)


def incoming(t,g):
    result = {}
    for a,expected in {
        PRUNE:[0x29a89d8,0x5603d95,0x5607d74], FILTER:[0x4211753],
        ITER:[0x3d5d4c8,0x3d5d518,0x4211f08,0x421223b], GUARD:[0x3d5d50e]
    }.items():
        rows = []
        for parent in sorted(g.referrers(a)|{a}):
            for b,k,pc in g.sites[parent]:
                if t.rel.get(b,b) != a:
                    continue
                if not (k in ("jump","call")):
                    raise AssertionError()
                op = b"\xff\x15" if b in SLOTS else (b"\xe9" if k=="jump" else b"\xe8")
                if not (t.read(pc,len(op)) == op and resolve(t,pc+len(op)) == b):
                    raise AssertionError()
                rows.append([pc,hex(parent),hex(t.fde[parent]),k,hex(b),t.read(pc,len(op)+4).hex()])
        if not (sorted(r[0] for r in rows) == expected):
            raise AssertionError()
        if not ({int(r[1],16) for r in rows}-{a} == g.referrers(a)):
            raise AssertionError()
        result[hex(a)] = sorted(rows)
    return result


def inventory(t,g):
    # Retain the frozen registry as the traversal stop set so the before/after
    # effect of each new dependency can be inspected separately.
    pool = insertion.prior["lookup"]["pool"]
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        pool.HERE, pool.REV = Path(tmp), REV
        sys.argv.append("--write")
        try:
            summary = pool.reconcile(t,g)
        finally:
            sys.argv.pop()
        with (Path(tmp)/"members.tsv").open() as f:
            header,*rows = csv.reader(f,delimiter="\t")
    byaddr = {int(r[0],16):r for r in rows}
    if not (len(rows) == len(byaddr) and not {FILTER,ITER,GUARD,NEXT,ENTRY,REMOVE,OWNED} & byaddr.keys()):
        raise AssertionError()
    if not (byaddr[PRUNE][1:4] == ["0x42119cd","evm","open"]):
        raise AssertionError()
    byaddr[PRUNE][3:5] = ["reloc",f"node115-evm-pool-prune-{PRUNE:x}"]
    byaddr[pool.POOL][4] = "RE-001-node115-evm-pool-count/records.json#pool"
    for r in rows:
        if r[4].startswith("records.json"):
            r[4] = "RE-001-node115-staking-map-closure/"+r[4]
    for c,s in summary["components"].items():
        s["split"] = Counter(r[3] for r in rows if r[2]==c)
        if not (sum(s["split"].values()) == s["count"]):
            raise AssertionError()
    closure.HERE = HERE
    closure.emit("members.tsv"," ".join(header),rows,"--write" in sys.argv)
    summary["members_sha256"] = sha((HERE/"members.tsv").read_bytes())
    insertion.HERE, insertion.REV, insertion.WORK = HERE, REV, WORK
    summary["edges"] = insertion.xrefs(g,rows)
    summary["frontier"] = insertion.frontier(g,rows,summary)
    summary["total"] = Counter(r[3] for r in rows)
    print("After prune",len(rows),summary["total"])
    return summary


def register(rows, paths):
    evidence, source = [str(p.relative_to(ROOT)) for p in paths]
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    registry = load()
    groups = {FP:[], CORE:[], ALLOC:[]}
    for i,r in enumerate(rows):
        a = r["start"]
        window = dict(id=f"node115-evm-pool-prune-{a:x}", label=LABEL[a], target="node115",
                      component="evm", start=a, end=r["end"], target_body_sha256=r["target_sha256"],
                      source_kind="Rust 1.95.0 ThinLTO, layout probe",
                      boundary_basis="Complete FDE, STT_FUNC, incoming calls, CFI and operand checks",
                      evidence=evidence, source=dict(path=source, encoding="binary", offset=r["source_offset"],
                      length=r["bytes"], body_sha256=r["source_body_sha256"]),
                      relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        shard = FP if a == PRUNE else CORE if a == GUARD else ALLOC
        if a != PRUNE:
            window["dependency"] = "rust-core" if shard == CORE else "rust-alloc"
        hits = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < r["end"] and a < w["end"]]
        if not (hits == [window] or (not hits and "--register" in sys.argv)):
            raise AssertionError(hits)
        if hits:
            if not (window in json.loads(Path(shard).read_bytes())["windows"]):
                raise AssertionError()
        groups[shard].append(window)
    if "--register" in sys.argv:
        for shard, entries in groups.items():
            pretty = Path(shard).read_text().startswith("{\n")
            upsert_windows(entries, shard=shard, evidence=pins)
            if pretty:
                path = Path(shard)
                path.write_text(json.dumps(json.loads(path.read_text()), indent=2)+"\n")
    else:
        if not (pins.items() <= registry["evidence_sha256"].items()):
            raise AssertionError()


def run():
    hashes,functions,data = objects("first")
    guard_hash,single,_ = objects("guard")
    if not (hashes == objects("second")[0] and guard_hash == objects("repeat")[0]):
        raise AssertionError()
    selected,separate = select(functions,single)
    t = base.Target()
    for slot,dest in SLOTS.items():
        if not (t.rel[slot] == dest and dest in t.fde):
            raise AssertionError()
    negative,_ = select(objects("negative")[1],single)
    alt = negative[FILTER]
    control = compare(t,FILTER,alt)
    if not (control["different_unmasked"] == [222] and negative[PRUNE][1][1] == selected[PRUNE][1][1]):
        raise AssertionError()
    control.update(source=alt[1][1].hex(),relocations=base.rows_for(alt[1]))
    helpers = {}
    for a in (NEXT,ENTRY,REMOVE,OWNED,GUARD):
        pair = selected[a]
        result = compare(t,a,pair)
        if a == GUARD:
            if not (result["different_unmasked"] == list(range(22,31))):
                raise AssertionError()
        else:
            if not (result["result"] == "qualified"):
                raise AssertionError(result)
        result.update(source=pair[1][1].hex(),relocations=base.rows_for(pair[1]))
        helpers[hex(a)] = result
    drops = {}
    for a,pair,collection in [(PRUNE,selected[PRUNE],functions),(FILTER,selected[FILTER],functions),
                              (ITER,selected[ITER],functions),(GUARD,separate,single)]:
        child = OTHER if a == PRUNE else TX
        name, = {n for n,b in zip(names(*pair),DEST[a],strict=True) if b==child}
        drop = collection[name]
        result = compare(t,child,drop)
        if not (result["result"] == "extent mismatch"):
            raise AssertionError()
        result.update(target_length=t.fde[child]-child,source=drop[1][1].hex(),relocations=base.rows_for(drop[1]))
        drops[hex(a)] = result
    image = Image(t.raw)
    frames = {r["start"]:r for r in eh_frame_records(t.raw)[1] if r["start"] in DEST}
    tables, rows, blob = {}, [], b""
    for a in DEST:
        pair = separate if a == GUARD else selected[a]
        row = check(t,image,frames,selected,a,pair,data,tables)
        row["source_offset"] = len(blob)
        blob += pair[1][1]
        rows.append(row)
    if not (len(blob) == 2174):
        raise AssertionError()
    graph = closure.Graph(t.raw,"--cache" in sys.argv)
    summary = inventory(t,graph)
    doc = dict(target_sha256=base.SHA,objects=hashes,guard_objects=guard_hash,records=rows,
               helpers=helpers,drops=drops,tables=tables,negative=control,imports=insertion.prior["imports"](t),
               callers=incoming(t,graph),slots={hex(x):[hex(a),hex(t.fde[a])] for x,a in SLOTS.items()},
               inventory=summary)
    raw = (json.dumps(doc,indent=1,sort_keys=True)+"\n").encode()
    evidence, source = HERE/"records.json", HERE/"bodies.bin"
    if "--write" in sys.argv:
        evidence.write_bytes(raw)
        source.write_bytes(blob)
    if not (evidence.read_bytes() == raw and source.read_bytes() == blob):
        raise AssertionError()
    if "--write" not in sys.argv or "--register" in sys.argv:
        register(rows,(evidence,source))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    run()
