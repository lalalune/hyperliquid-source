"""Static EVM pool insertion and recursive stable sort on Linux node #115."""
from collections import Counter
import csv
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
WORK = ROOT/"work/pool-insert"
FILTER = ROOT/"research/work-items/RE-001-node115-evm-pool-filters"
prior = runpy.run_path(str(FILTER/"replay_filters.py"))
from replay import base, closure, compare, resolve, sha, v
from elftools.elf.elffile import ELFFile
from fde_extents import eh_frame_records
from ownership import Image
from vaults_registry_i3925 import load, upsert_windows

REV = "29d7a775af14e310ab2bf1513db5827a17200885"
ADD, QUICK, MEDIAN = 0x4212270, 0x424eb60, 0x435ee10
DRIFT, SMALL, LARGE = 0x3de7110, 0x436c390, 0x36e2350
ENTRY, INSERT, DROP, GROW = 0x3cd2170, 0x3f154c0, 0x4233530, 0x43bd240
KEEP, RETAIN, DEDUP = 0x42106a0, 0x3d98660, 0x3d995c0
COPY, MOVE, RESUME = 0x64df508, 0x64df568, 0x63f0a50
PRIMARY, SECONDARY = 0x7c9820, 0x7c97f8
SLOTS = {0x64e60b8:GROW, 0x64e8fc8:LARGE, 0x64df4c0:0x1680cab,
         0x64e9780:QUICK, 0x64df6b8:0x1680e80, 0x64df570:0x16817e0}
NAMES = {ENTRY:"5entry17", INSERT:"14or_insert_with", RETAIN:"retain_mut", GROW:"grow_one",
         DEDUP:"dedup_by", DROP:"drop_in_place$LT$alt_evm_decode..node..TransactionSigned", SMALL:"insertion_sort_shift_left",
         LARGE:"driftsort_main", DRIFT:"drift4sort", MEDIAN:"median3_rec", QUICK:"quicksort9quicksort",
         0x1680cab:"panic_in_cleanup", 0x1680e80:"panic_fmt", 0x16817e0:"slice_index_fail",
         COPY:"memcpy", MOVE:"memmove", RESUME:"_Unwind_Resume"}
DEST = {
    ADD:[ENTRY,INSERT,RETAIN,ENTRY,INSERT,COPY,0x64e60b8,COPY,DEDUP,MOVE,0x4507f0,
         DROP,SMALL,0x64e8fc8,DROP,0x64df4c0,DROP,RESUME,0x64df4c0],
    QUICK:[SMALL,PRIMARY,SECONDARY,PRIMARY,SECONDARY,MEDIAN,SECONDARY,PRIMARY,SECONDARY,
           COPY,COPY,COPY,PRIMARY,COPY,PRIMARY,COPY,0x64e9780,SECONDARY,SECONDARY,COPY,
           PRIMARY,COPY,COPY,COPY,COPY,PRIMARY,SECONDARY,DRIFT,0x7c95f1,0x64840d0,
           0x64df6b8,0x64840e8,0x64df570],
    MEDIAN:[MEDIAN,MEDIAN,MEDIAN,0x7cb9a0,0x7cb978]}
WIRE_A, WIRE_B, FREE = 0x42339f0, 0x4233ab0, 0x64df4a0
SLOTS[FREE] = 0x635de30
NAMES.update({WIRE_A:"TxEip4844Wire", WIRE_B:"TxEip7702Wire", 0x635de30:"_rjem_sdallocx"})
PANIC = [0x7c9783,0x6484908,0x64df6b8]
DEST[DROP] = [0x7c7c50,FREE,FREE,WIRE_A,FREE,FREE,WIRE_B] + PANIC + (
    PANIC+[0x64df4c0])*4 + [RESUME] + PANIC + [0x64df4c0]
SIZES = {ADD:589, QUICK:2136, MEDIAN:363, DROP:752}
LABEL = {DROP:"core drop_in_place for the signed transaction in EVM pool insertion",
         ADD:"EVM pool insertion with conditional expiry, sort, deduplication and limit",
         QUICK:"core stable quicksort for EVM pool items",
         MEDIAN:"core median3_rec for EVM pool items"}
FP, CORE = prior["FP"], prior["CORE"]


def objects(label):
    hashes, functions, chosen = {}, {}, {}
    for path in sorted((WORK/label).glob("filter.filter*.o")):
        hashes[path.name] = sha(path.read_bytes())
        obj = base.Obj(path)
        for f in obj.funcs:
            if not (f[0] not in functions):
                raise AssertionError()
            functions[f[0]] = obj,f
            for a in ([DROP] if label.startswith("wire-") else [ADD,QUICK,MEDIAN]):
                if (f[0] == "add" if a == ADD else NAMES[a] in f[0] and len(f[1]) == SIZES[a]):
                    if not (a not in chosen):
                        raise AssertionError()
                    chosen[a] = obj,f
    if not (len(hashes) == 16):
        raise AssertionError()
    return hashes,functions,chosen


def data(t, obj, fn, sym, b):
    j = sym["st_shndx"]
    raw = obj.bytes(j)
    if b == 0x7c7c50:
        if not (sym["st_value"] == 0 and raw == bytes(16)):
            raise AssertionError()
        if not (sorted(obj.relocs[j]) == [0,4,8,12]):
            raise AssertionError()
        branches = []
        for off,(k,s,d) in sorted(obj.relocs[j].items()):
            if not (k == 2 and s["st_value"] == 0 and s["st_shndx"] == fn[3]):
                raise AssertionError()
            target = DROP+d-off
            if not (target == b+struct.unpack("<i",t.read(b+off,4))[0]):
                raise AssertionError()
            if not (target in v.instructions(t.read(DROP,SIZES[DROP]),DROP)):
                raise AssertionError()
            branches.append(hex(target))
        return dict(raw=t.read(b,16).hex(),branches=branches)
    if not (sym["st_value"] == 0 and raw == t.read(b,len(raw)) != t.read(b+1,len(raw))):
        raise AssertionError()
    if b == 0x6484908:
        if not (raw == struct.pack("<QQII",0,86,91,18) and list(obj.relocs[j]) == [0]):
            raise AssertionError()
        k,s,d = obj.relocs[j][0]
        if not (k == 1 and t.rel[b] == 0x442e47):
            raise AssertionError()
        pos = s["st_value"]+d
        path = obj.bytes(s["st_shndx"])[pos:pos+86]
        if not (path == t.read(t.rel[b],86) and path.endswith(b"/sys/sync/once/futex.rs")):
            raise AssertionError()
        return dict(raw=raw.hex(),address=hex(t.rel[b]),path=path.decode(),line=91,column=18)
    if b in (0x64840d0,0x64840e8):
        if not (len(raw) == 24 and list(obj.relocs[j]) == [0]):
            raise AssertionError()
        k,s,d = obj.relocs[j][0]
        if not ((k,s["st_value"],d) == (1,0,0) and t.rel[b] == 0x440d59):
            raise AssertionError()
        path = obj.bytes(s["st_shndx"])
        if not (path[-1:] == b"\0"):
            raise AssertionError()
        path = path[:-1]
        if not (path == t.read(t.rel[b],95) and path.endswith(b"/slice/sort/stable/quicksort.rs")):
            raise AssertionError()
        line,col = (77,31) if b == 0x64840d0 else (71,23)
        if not (raw == struct.pack("<QQII",0,95,line,col)):
            raise AssertionError()
        return dict(raw=raw.hex(),address=hex(t.rel[b]),path=path.decode(),line=line,column=col)
    if not (not obj.relocs.get(j)):
        raise AssertionError()
    if not (raw == {PRIMARY:struct.pack("<5Q",128,120,136,152,136),
                   SECONDARY:struct.pack("<5Q",80,96,96,96,96),
                   0x7c9783:b"internal error: entered unreachable code: invalid Once state",
                   0x4507f0:struct.pack("<QQ",5,0), 0x7c95f1:b"mid > len"}[
                   {0x7cb9a0:PRIMARY,0x7cb978:SECONDARY}.get(b,b)]):
        raise AssertionError()
    return dict(raw=raw.hex())


def check(t, image, frames, functions, chosen, a, helpers, tables):
    obj, fn = chosen[a]
    if not (len(fn[1]) == SIZES[a] == t.fde[a]-a):
        raise AssertionError()
    if not (compare(t,a,chosen[a])["result"] == "qualified"):
        raise AssertionError()
    raw = t.read(a,SIZES[a])
    if not ([p for p in t.bylen[SIZES[a]] if t.read(p,len(raw)) == raw] == [a]):
        raise AssertionError()
    if a in (ADD,DROP):
        with open(obj.sections[fn[3]].stream.name,"rb") as stream:
            cfi = prior["leaves"]["unwind"](ELFFile(stream),image,frames[a],fn[0])
        if not (cfi["fde_fixed_equal"]):
            raise AssertionError()
    else:
        cfi = prior["unwind"](obj,fn,image,frames[a])
    fields, bindings = base.rows_for(fn), []
    for row,(x,k,s,d),b in zip(fields,fn[2],DEST[a],strict=True):
        name = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        if not (row["offset"] == x and d == -4 and resolve(t,a+x) == b):
            raise AssertionError()
        target = SLOTS.get(b,b)
        if target not in NAMES:
            if not (k == 2):
                raise AssertionError()
            tables[hex(b)] = data(t,obj,fn,s,b)
        else:
            if not (NAMES[target] in name):
                raise AssertionError()
            if not (k == (9 if b in SLOTS or b in (COPY,MOVE) else 4)):
                raise AssertionError()
            if b in SLOTS:
                if not (t.rel[b] == target and target in t.fde):
                    raise AssertionError()
            if target in (COPY,MOVE,RESUME):
                if not (name == NAMES[target]):
                    raise AssertionError()
            elif target in (QUICK,MEDIAN):
                if not (name == chosen[target][1][0]):
                    raise AssertionError()
            elif target in (ENTRY,INSERT,RETAIN,DEDUP,DROP,GROW,SMALL,LARGE,DRIFT,WIRE_A,WIRE_B):
                pair = functions[name]
                cmp = compare(t,target,pair)
                if not (cmp["result"] == ("qualified" if target in (SMALL,GROW,WIRE_A) else "extent mismatch")):
                    raise AssertionError()
                rec = dict(start=target,end=t.fde[target],symbol=name,comparison=cmp,
                           source_sha256=sha(pair[1][1]),target_sha256=sha(t.read(target,t.fde[target]-target)))
                if not (helpers.setdefault(hex(target),rec) == rec):
                    raise AssertionError()
        bindings.append([x,name,hex(b)])
    accept = prior["leaves"]["accepted"]
    if not (accept(a,fn[1],raw,bindings) and not accept(a,fn[1],raw[1:],bindings)):
        raise AssertionError()
    if not (not accept(a,fn[1],t.read(a+1,len(raw)),bindings)):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accept(a,fn[1],bad,bindings)):
            raise AssertionError()
    metrics = base.byte_progress.compare(fn[1],raw,fields)
    print(hex(a),metrics["raw_equal_bytes"],"raw",metrics["non_relocation_bytes"],"fixed",len(raw),"total")
    return dict(start=a,end=t.fde[a],symbol=fn[0],target=raw.hex(),target_sha256=sha(raw),
                source_body_sha256=sha(fn[1]),relocations=fields,bindings=bindings,unwind=cfi,**metrics)


def incoming(t,g):
    caller = prior["trace"](t,g)
    edges = {}
    for parent,child,sites in [(DRIFT,QUICK,[0x3de7275,0x3de76af,0x3de7726,0x3de79cb]),
                               (QUICK,MEDIAN,[0x424ed18])]:
        if not (g.referrers(child) == {parent}):
            raise AssertionError()
        pcs = [pc for b,k,pc in g.sites[parent] if k=="call" and t.rel.get(b,b)==child]
        if not (sorted(pcs) == sites):
            raise AssertionError()
        edges[hex(child)] = [hex(parent),hex(t.fde[parent]),list(map(hex,sites))]
    if not (g.referrers(DROP) == {ADD,0x42119d0}):
        raise AssertionError()
    sites = sorted(pc for parent in g.referrers(DROP) for b,k,pc in g.sites[parent]
                   if k=="call" and b==DROP)
    if not (sites == [0x4212216,0x421222e,0x421241e,0x4212497,0x42124aa]):
        raise AssertionError()
    ops = v.instructions(t.read(DROP,SIZES[DROP]),DROP)
    calls = [pc for pc,op in ops.items() if op.mnemonic=="call" and
             op.op_str in ("r12","qword ptr [rax + 0x20]")]
    if not (calls == [0x4233568,0x42335cb,0x4233603,0x423367b,0x42336b0]):
        raise AssertionError()
    return dict(drop_incoming=list(map(hex,sites)),drop_indirect=list(map(hex,calls)),paths=caller["sort_paths"],incoming=caller["incoming"][hex(ADD)],sort_callers=edges)


def register(rows, paths):
    evidence, source = [str(p.relative_to(ROOT)) for p in paths]
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    registry = load()
    groups = {FP:[], CORE:[]}
    for i,r in enumerate(rows):
        a = r["start"]
        window = dict(id=f"node115-evm-pool-insert-{a:x}", label=LABEL[a], target="node115",
                      component="evm", start=a, end=r["end"], target_body_sha256=r["target_sha256"],
                      source_kind="Rust 1.95.0 ThinLTO, layout probe" if a==DROP else "Rust 1.95.0 rlib, layout probe",
                      boundary_basis="Complete FDE, STT_FUNC, incoming calls, CFI and operand checks",
                      evidence=evidence, source=dict(path=source, encoding="binary", offset=r["source_offset"],
                      length=r["bytes"], body_sha256=r["source_body_sha256"]),
                      relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        shard = FP if a == ADD else CORE
        if a != ADD:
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


def xrefs(g,rows):
    # Reuse the frozen edge rows verbatim where a member has not moved.
    source = FILTER.parent/"RE-001-node115-seven-component-closure"/"xrefs.tsv"
    old = source.read_text().splitlines()
    members = {c:{int(r[0],16) for r in rows if r[2]==c} for c in closure.LANE}
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        closure.HERE = Path(tmp)
        counts = closure.xrefs(g,members,True)
        raw = (Path(tmp)/"xrefs.tsv").read_bytes()
    header,*lines = raw.decode().splitlines()
    if not (header == old[0] and len(lines)==len(rows)==len(set(lines))):
        raise AssertionError()
    base = set(old[1:])
    delta = [r.split("\t") for r in lines if r not in base]
    closure.HERE = HERE
    closure.emit("extra-xrefs.tsv",header,delta,"--write" in sys.argv)
    return dict(source_sha256=sha(source.read_bytes()),extra=len(delta),shared=len(lines)-len(delta),
                reconstructed_sha256=sha(raw),counts=counts)


def frontier(g,rows,summary):
    import subprocess
    source = subprocess.check_output(["git","show",REV+":research/catalogue/byte-coverage.json"])
    if not (sha(source) == summary["sha256"]):
        raise AssertionError()
    data = json.loads(source)
    known = {r["start"] for r in data["windows"]+data["extent_mismatches"]
             if r["target"]=="node115" and g.end.get(r["start"])==r["end"]}
    allocated = {int(r[0],16) for r in rows}
    loc,_,anchors = closure.anchors(g)
    rows_out, stats = [], {}
    for c in closure.LANE:
        own = {int(r[0],16) for r in rows if r[2] == c}
        paths = closure.walk(g,own,known)
        outside = {a for k,a in paths if k=="f" and a not in allocated and a not in known}
        if not (len(outside) == summary["components"][c]["near"]):
            raise AssertionError()
        kinds = Counter()
        for a in sorted(outside):
            refs = g.referrers(a)
            local = refs & own
            if not local:
                kinds["transitive"] += 1
                continue
            kind = "exclusive" if refs == local else "shared"
            kinds[kind] += 1
            edges = []
            for parent in sorted(local):
                for ptr,op,site in g.sites[parent]:
                    x = g.rel.get(ptr) if g.within(".got",ptr) else ptr
                    if x and g.func(x) == a:
                        edges.append(f"{parent:x}@{site:x}/{op}>{x:x}")
            if not edges:
                kinds["data_only"] += 1
            trail = [("f",a)]
            while (pred := paths[trail[-1]]) is not None:
                if not (trail[-1] in g.edges[pred]):
                    raise AssertionError()
                trail.append(pred)
            if not (trail[-1][1] in own):
                raise AssertionError()
            rows_out.append([c,hex(a),hex(g.end[a]),kind,len(local),len(refs),
                             closure.join(loc[a]),closure.join(anchors[a]),closure.join(edges),
                             ">".join(f"{k}{x:x}" for k,x in reversed(trail))])
        if not (kinds["exclusive"]+kinds["shared"]+kinds["transitive"] == len(outside)):
            raise AssertionError()
        stats[c] = kinds
    closure.emit("outside.tsv","component start end referrers local all locations anchors sites path",
                 rows_out,"--write" in sys.argv)
    return stats


def inventory(t,g):
    # Replay the seven-way graph join and update only the new insertion comparison.
    pool = prior["lookup"]["pool"]
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        pool.HERE, pool.REV = Path(tmp), REV
        sys.argv.append("--write")
        try:
            summary = pool.reconcile(t,g)
        finally:
            sys.argv.pop()
        with (Path(tmp)/"members.tsv").open() as f:
            header,*rows = csv.reader(f,delimiter="\t")
    byaddr = {int(row[0],16):row for row in rows}
    if not (len(byaddr) == len(rows) and not {QUICK,MEDIAN,DROP} & byaddr.keys()):
        raise AssertionError()
    if not (byaddr[ADD][1:4] == ["0x42124bd","evm","open"]):
        raise AssertionError()
    byaddr[ADD][3:5] = ["reloc",f"node115-evm-pool-insert-{ADD:x}"]
    byaddr[pool.POOL][4] = "RE-001-node115-evm-pool-count/records.json#pool"
    if not (byaddr[KEEP][2:4] == ["evm","reloc"]):
        raise AssertionError()
    for c,s in summary["components"].items():
        s["split"] = Counter(row[3] for row in rows if row[2] == c)
        if not (sum(s["split"].values()) == s["count"]):
            raise AssertionError()
    closure.HERE = HERE
    closure.emit("members.tsv"," ".join(header),rows,"--write" in sys.argv)
    summary["members_sha256"] = sha((HERE/"members.tsv").read_bytes())
    summary["edges"] = xrefs(g,rows)
    summary["frontier"] = frontier(g,rows,summary)
    summary["total"] = Counter(row[3] for row in rows)
    print(len(rows),summary["total"])
    return summary


def run():
    if not (__debug__):
        raise AssertionError()
    hashes, funcs, chosen = objects("first")
    if not (hashes == objects("second")[0]):
        raise AssertionError()
    wire_hashes, wire_funcs, wire = objects("wire-first")
    if not (wire_hashes == objects("wire-second")[0]):
        raise AssertionError()
    chosen.update(wire)
    if not (chosen.keys() == DEST.keys()):
        raise AssertionError()
    if not (chosen[DROP][1][0] in funcs):
        raise AssertionError()
    t = base.Target()
    other, = [(obj,f) for obj,f in objects("order")[1].values()
              if NAMES[QUICK] in f[0] and len(f[1]) > 2000]
    order = compare(t,QUICK,other)
    if not (order["result"] == "extent mismatch" and order["length"] == 2129):
        raise AssertionError()
    order.update(source=other[1][1].hex(),relocations=base.rows_for(other[1]))
    control = objects("control")[2][ADD]
    miss = compare(t,ADD,control)
    if not (miss["different_unmasked"] == [336,371,472]):
        raise AssertionError()
    miss.update(source=control[1][1].hex(),relocations=base.rows_for(control[1]))
    image = Image(t.raw)
    frames = {r["start"]:r for r in eh_frame_records(t.raw)[1] if r["start"] in DEST}
    helpers, tables, rows, blob = {}, {}, [], b""
    for a in DEST:
        row = check(t,image,frames,wire_funcs if a==DROP else funcs,chosen,a,helpers,tables)
        row["source_offset"] = len(blob)
        blob += chosen[a][1][1]
        rows.append(row)
    if not (len(blob) == 3840):
        raise AssertionError()
    print([(a,r['comparison']['length']) for a,r in helpers.items()])
    g = closure.Graph(t.raw,"--cache" in sys.argv)
    doc = dict(inventory=inventory(t,g),target_sha256=base.SHA,objects=hashes,records=rows,helpers=helpers,tables=tables,
               control=miss,order_control=order,wire_objects=wire_hashes,imports=prior["imports"](t),callers=incoming(t,g),
               slots={hex(x):[hex(a),hex(t.fde[a])] for x,a in SLOTS.items()})
    raw = (json.dumps(doc,indent=1,sort_keys=True)+"\n").encode()
    evidence, source = HERE/"records.json", HERE/"bodies.bin"
    if "--write" in sys.argv:
        evidence.write_bytes(raw)
        source.write_bytes(blob)
    if not (evidence.read_bytes() == raw and source.read_bytes() == blob):
        raise AssertionError()
    if "--write" not in sys.argv or "--register" in sys.argv:
        register(rows, (evidence,source))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    run()
