"""RE-001 #3929. Verify the #115 EVM pool priority queue and both sort paths."""
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/evm-pool-queue"
sys.path.insert(0, str(HERE.parent/"RE-001-node115-evm-pool-insert"))
import replay_insert as insertion
from replay_insert import (base, closure, compare, resolve, sha, v, ELFFile, Image,
                           eh_frame_records, load, upsert_windows, FP, CORE)

REV = "4e024ea5ff039784fb443dcaf78f5f0bfa735467"
QUEUE, SMALL, QUICK = 0x42124c0, 0x4376280, 0x42ee730
NEXT, PUSH, LARGE, DRIFT, MEDIAN = 0x4505a10, 0x4545820, 0x36fc1d0, 0x3e61d00, 0x4360630
COPY, RESUME, FREE = 0x64df508, 0x63f0a50, 0x64df4a0
KEY, BRANCH = 0x7c9820, 0x7c9dd0
SLOTS = {0x64e93c8:LARGE, 0x64e9ff0:QUICK, FREE:0x635de30, 0x64df6b8:0x1680e80,
         0x64df570:0x16817e0, 0x64e6e20:QUEUE}
SYMBOL = {QUEUE:"queue", NEXT:"4next17", PUSH:"4push17", LARGE:"driftsort_main",
          SMALL:"insertion_sort_shift_left", QUICK:"quicksort9quicksort",
          DRIFT:"drift4sort", MEDIAN:"median3_rec"}
DEST = {QUEUE:[NEXT,PUSH,SMALL,0x64e93c8,FREE,RESUME],
        SMALL:[COPY,0x7cb9a0,COPY,0x7cb9a0,COPY,BRANCH],
        QUICK:[SMALL,KEY,MEDIAN,KEY,COPY,COPY,COPY,KEY,COPY,KEY,COPY,0x64e9ff0,KEY,
               COPY,COPY,COPY,COPY,COPY,COPY,KEY,DRIFT,0x7c95f1,0x64840d0,0x64df6b8,
               0x64840e8,0x64df570]}
LABEL = {QUEUE:"EVM pool priority heap from the lowest nonce per nonempty account",
         SMALL:"core insertion_sort_shift_left for descending EVM pool nonces",
         QUICK:"core stable quicksort for descending EVM pool nonces"}


def objects(label):
    hashes, selected = {}, {}
    for prefix in ("tip","order"):
        for path in sorted((WORK/label).glob(f"tip.{prefix}.*.o")):
            obj = base.Obj(path)
            for f in obj.funcs:
                for a, part in SYMBOL.items():
                    if part not in f[0]:
                        continue
                    key = (prefix,a)
                    if not (key not in selected):
                        raise AssertionError()
                    selected[key] = (obj,f)
                    hashes[path.name] = sha(path.read_bytes())
    if not (set(selected) == ({("tip",a) for a in (NEXT,PUSH,QUEUE,SMALL)} |
                             {("order",a) for a in (SMALL,QUICK,DRIFT,LARGE,MEDIAN)})):
        raise AssertionError()
    return hashes, selected


def branches(t,obj,fn,sym):
    j = sym["st_shndx"]
    if not (sym["st_value"] == 0 and obj.bytes(j) == bytes(20)):
        raise AssertionError()
    if not (sorted(obj.relocs[j]) == list(range(0,20,4))):
        raise AssertionError()
    raw = t.read(BRANCH,20)
    ops = v.instructions(t.read(SMALL,655),SMALL)
    targets = []
    for off,(k,s,d) in sorted(obj.relocs[j].items()):
        if not (k == 2 and s["st_shndx"] == fn[3] and s["st_value"] == 0):
            raise AssertionError()
        pc = SMALL+d-off
        if not (pc == BRANCH+struct.unpack_from("<i",raw,off)[0] and pc in ops):
            raise AssertionError()
        targets.append(hex(pc))
    return dict(raw=raw.hex(),targets=targets)


def plain_unwind(obj, fn, image, row):
    # Plain zR frames, as in the buffered-leaf selector.
    if not (row["lsda"] is None):
        raise AssertionError()
    sec, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    frame = obj.bytes(sec)
    pos, = [x-8 for x, (k, s, d) in obj.relocs[sec].items()
            if k == 2 and s["st_shndx"] == fn[3] and s["st_value"]+d == fn[4]]

    def record(data, offset):
        return data[offset:offset+4+struct.unpack_from("<I", data, offset)[0]]

    source = record(frame, pos)
    target = record(image.data, image.offset(row["fde"]))
    cie = record(frame, pos+4-struct.unpack_from("<I", source, 4)[0])
    if not (cie == record(image.data, image.offset(row["cie"]))):
        raise AssertionError()
    short,long = sorted((source[12:],target[12:]),key=len)
    if not (len(long)-len(short) in (0,4)):
        raise AssertionError()
    if not (long == short+bytes(len(long)-len(short))):
        raise AssertionError()
    return dict(**row, source_fde=source.hex(), target_fde=target.hex(), cie_bytes=cie.hex())


def check(t,image,frames,selected,a,tables):
    prefix = "order" if a == QUICK else "tip"
    obj,fn = selected[prefix,a]
    if not (compare(t,a,(obj,fn))["result"] == "qualified"):
        raise AssertionError()
    n = len(fn[1])
    if not (n == t.fde[a]-a and a+1 not in t.fde):
        raise AssertionError()
    raw = t.read(a,n)
    if not ([x for x in t.bylen[n] if t.read(x,n)==raw] == [a]):
        raise AssertionError()
    if a == QUEUE:
        with open(obj.sections[fn[3]].stream.name,"rb") as f:
            cfi = insertion.prior["leaves"]["unwind"](ELFFile(f),image,frames[a],fn[0])
        left,right = (bytes.fromhex(cfi[k]) for k in ("source_fde","target_fde"))
        if not (left[12:17]==right[12:17] and left[21:]==right[21:]+bytes(4)):
            raise AssertionError()
    else:
        cfi = plain_unwind(obj,fn,image,frames[a])
    fields = base.rows_for(fn)
    bindings = []
    for field,(x,k,s,d),b in zip(fields,fn[2],DEST[a],strict=True):
        if not (x == field["offset"] and d == -4 and resolve(t,a+x) == b):
            raise AssertionError()
        if not (fn[1][x:x+4] == bytes(4)):
            raise AssertionError()
        name = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        dest = SLOTS.get(b,b)
        if k == 2:
            table = branches(t,obj,fn,s) if b==BRANCH else insertion.data(t,obj,fn,s,b)
            if not (tables.setdefault(hex(b),table) == table):
                raise AssertionError()
        else:
            if not (k == (9 if b in SLOTS or b == COPY else 4)):
                raise AssertionError()
            if dest in SYMBOL:
                crate = "order" if dest == LARGE else prefix
                if not (name == selected[crate,dest][1][0]):
                    raise AssertionError()
            else:
                if not (insertion.NAMES[dest] in name):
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
        QUEUE:[0x29a6e24,0x56021c0,0x5606252],
        SMALL:[0x4212702,0x42ee78a], LARGE:[0x421271e],
        DRIFT:[0x36fc286,0x42eedfc], MEDIAN:[0x42ee85b],
        QUICK:[0x3e61e7b,0x3e621ef,0x3e62273,0x3e6249b,0x42eeb48]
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
    if not (len(rows) == len(byaddr) and not {SMALL,QUICK,DRIFT,MEDIAN,LARGE,NEXT,PUSH} & byaddr.keys()):
        raise AssertionError()
    if not (byaddr[QUEUE][1:4] == ["0x4212774","evm","open"]):
        raise AssertionError()
    byaddr[QUEUE][3:5] = ["reloc",f"node115-evm-pool-queue-{QUEUE:x}"]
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
    print("After queue",len(rows),summary["total"])
    return summary


def register(rows, paths):
    evidence, source = [str(p.relative_to(ROOT)) for p in paths]
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    registry = load()
    groups = {FP:[], CORE:[]}
    for i,r in enumerate(rows):
        a = r["start"]
        window = dict(id=f"node115-evm-pool-queue-{a:x}", label=LABEL[a], target="node115",
                      component="evm", start=a, end=r["end"], target_body_sha256=r["target_sha256"],
                      source_kind="Rust 1.95.0 ThinLTO, layout probe",
                      boundary_basis="Complete FDE, STT_FUNC, incoming calls, CFI and operand checks",
                      evidence=evidence, source=dict(path=source, encoding="binary", offset=r["source_offset"],
                      length=r["bytes"], body_sha256=r["source_body_sha256"]),
                      relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        shard = FP if a == QUEUE else CORE
        if a != QUEUE:
            window["dependency"] = "rust-core"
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
    hashes,selected = objects("first")
    if not (hashes == objects("second")[0]):
        raise AssertionError()
    t = base.Target()
    for slot,dest in SLOTS.items():
        if not (t.rel[slot] == dest and dest in t.fde):
            raise AssertionError()
    negative = objects("negative")[1]
    alt = negative["tip",QUEUE]
    control = compare(t,QUEUE,alt)
    if not (control["different_unmasked"] == [477,480,483]):
        raise AssertionError()
    control.update(source=alt[1][1].hex(),relocations=base.rows_for(alt[1]))
    helpers = {}
    for (prefix,a),pair in selected.items():
        if a in DEST and not (a == SMALL and prefix == "order"):
            continue
        result = compare(t,a,pair)
        if not (result["result"] == ("extent mismatch" if a == LARGE else "qualified")):
            raise AssertionError()
        if a == LARGE:
            if not (result["length"] == 238 and t.fde[a]-a == 258):
                raise AssertionError()
        if not (negative[prefix,a][1][1] == pair[1][1]):
            raise AssertionError()
        result.update(source=pair[1][1].hex(),relocations=base.rows_for(pair[1]))
        helpers[hex(a)] = result
    image = Image(t.raw)
    frames = {r["start"]:r for r in eh_frame_records(t.raw)[1] if r["start"] in DEST}
    tables, rows, blob = {}, [], b""
    for a in DEST:
        row = check(t,image,frames,selected,a,tables)
        row["source_offset"] = len(blob)
        blob += selected["order" if a==QUICK else "tip",a][1][1]
        rows.append(row)
    if not (len(blob) == 3141):
        raise AssertionError()
    graph = closure.Graph(t.raw,"--cache" in sys.argv)
    doc = dict(target_sha256=base.SHA,objects=hashes,records=rows,helpers=helpers,tables=tables,
               negative=control,imports=insertion.prior["imports"](t),callers=incoming(t,graph),
               slots={hex(x):[hex(a),hex(t.fde[a])] for x,a in SLOTS.items()},inventory=inventory(t,graph))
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
