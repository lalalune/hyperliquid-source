"""RE-001 #3929. Static EVM pool expiry and adjacent-key removal."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
LOOKUP = ROOT / "research/work-items/RE-001-node115-evm-pool-lookup"
import runpy
lookup = runpy.run_path(str(LOOKUP / "verify.py"))
from replay import base, closure, compare, resolve, sha, v
from elftools.elf.elffile import ELFFile
from ownership import Image
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load, upsert_windows
unwind, leaves = lookup["unwind"], lookup["leaves"]
WORK = ROOT / "work/pool-full"
KEEP, RETAIN, DEDUP, INSERT, DROP = 0x42106a0, 0x3d98660, 0x3d995c0, 0x4212270, 0x3d85960
SORT = 0x436c390
SLOT = {0x64e0f70: (0x15ed960, "duration_from_seconds"),
        0x64e0f78: (0x162a9a0, "overflowing_add_signed"), 0x64e0aa0: (0x16290d0, "add_days")}
IMPORT = {0x64df508:"memcpy", 0x64df568:"memmove", 0x64ee178:"_Unwind_Resume"}
COPY, MOVE, RESUME = 0x64df508, 0x64df568, 0x63f0a50
DEST = {SORT:[COPY,0x7cb9a0,0x7cb978,COPY,0x7cb978,0x7cb9a0,COPY,0x7c9dbc],
        KEEP: [0x459ac0, *SLOT, 0x4679d0, 0x4679d8, 0x4679d4],
        RETAIN: [KEEP, DROP, COPY, KEEP, DROP, MOVE, RESUME],
        DEDUP: [0x7be368, DROP, COPY, DROP, MOVE, RESUME]}
SIZES = {SORT:780, KEEP:345, RETAIN:385, DEDUP:355}
LABEL = {SORT:"core insertion_sort_shift_left for EVM pool u64 ascending and u128 descending",
         KEEP:"EVM pool strict one-day expiry predicate",
         RETAIN:"alloc Vec::retain_mut for EVM pool timestamps with saturating removal counter",
         DEDUP:"alloc Vec::dedup_by for EVM pool tag-dependent u64 key"}
FP = "research/byte-windows/fp-evm.json"
CORE = "research/byte-windows/dep-rust-core-02.json"
ALLOC = "research/byte-windows/dep-rust-alloc-02.json"


def objects(label):
    functions = {}
    hashes = {}
    for path in sorted((WORK / label).glob("filter.filter*.o")):
        obj = base.Obj(path)
        hashes[path.name] = sha(path.read_bytes())
        for f in obj.funcs:
            if f[0] == "add":
                functions[INSERT] = obj, f
            if "insertion_sort_shift_left" in f[0] and len(f[1]) == 780:
                functions[SORT] = obj, f
            for a, name in [(KEEP, "4keep17"), (RETAIN, "retain"), (DEDUP, "8dedup_by17"), (DROP, "filter..Tx$u20$as$u20$core..ops..drop..Drop")]:
                if name in f[0] and f[0].startswith("_ZN"):
                    if not (a not in functions):
                        raise AssertionError()
                    functions[a] = obj, f
    if not (functions.keys() >= {KEEP, RETAIN, DEDUP, DROP, INSERT}):
        raise AssertionError()
    return hashes, functions


def constants(t, funcs, label):
    obj, fn = funcs[KEEP]
    _, _, seconds, _ = fn[2][0]
    if not (seconds["st_value"] == 0):
        raise AssertionError()
    if not (obj.bytes(seconds["st_shndx"]) == t.read(0x459ac0, 8) == struct.pack("<d", 86400.)):
        raise AssertionError()
    maximum, = {s.name for _,_,s,_ in fn[2][-3:]}
    if not ([d for _,_,_,d in fn[2][-3:]] == [-4, 4, 0]):
        raise AssertionError()
    support, = (WORK / label).glob("filter.support*.o")
    with support.open("rb") as stream:
        elf = ELFFile(stream)
        ref, = elf.get_section_by_name(".symtab").get_symbol_by_name(maximum)
        pos = ref["st_value"]
        raw = elf.get_section(ref["st_shndx"]).data()[pos:pos+ref["st_size"]]
    if not (raw == t.read(0x4679d0, 12) == struct.pack("<iII", 0x7fffd6de, 86399, 999999999)):
        raise AssertionError()
    obj, fn = funcs[DEDUP]
    _, _, table, _ = fn[2][0]
    offsets = obj.bytes(table["st_shndx"])
    if not (table["st_value"] == 0):
        raise AssertionError()
    if not (offsets == t.read(0x7be368, 40) == struct.pack("<5Q", 128,120,136,152,136)):
        raise AssertionError()
    if not (offsets != t.read(0x7be370,40)):
        raise AssertionError()
    return dict(maximum=raw.hex(), seconds=t.read(0x459ac0,8).hex(), offsets=offsets.hex())


def imports(t):
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".dynsym")
        found = {}
        for name, kind in [(".rela.dyn",6), (".rela.plt",7)]:
            for r in elf.get_section_by_name(name).iter_relocations():
                x = r["r_offset"]
                if x in IMPORT:
                    if not (r["r_info_type"] == kind and r["r_addend"] == 0):
                        raise AssertionError()
                    found[x] = table.get_symbol(r["r_info_sym"]).name
    if not (found == IMPORT and t.read(RESUME,2) == b"\xff\x25"):
        raise AssertionError()
    if not (resolve(t, RESUME+2) == 0x64ee178):
        raise AssertionError()
    return {hex(x):name for x,name in found.items()}


def compare_one(t, image, frames, funcs, a):
    obj, fn = funcs[a]
    result = compare(t, a, (obj, fn))
    if not (result["result"] == "qualified" and len(fn[1]) == SIZES[a]):
        raise AssertionError()
    frame = frames[a]
    if a in (KEEP, SORT):
        cfi = unwind(obj, fn, image, frame)
    else:
        with open(obj.sections[fn[3]].stream.name, "rb") as stream:
            cfi = leaves["unwind"](ELFFile(stream), image, frame, fn[0])
        if not (cfi["fde_fixed_equal"]):
            raise AssertionError()
    if not ([x for x in t.bylen[SIZES[a]] if t.read(x,SIZES[a]) == t.read(a,SIZES[a])] == [a]):
        raise AssertionError()
    bindings = []
    for (x,k,s,d), b in zip(fn[2], DEST[a], strict=True):
        if not (resolve(t, a+x) == b):
            raise AssertionError()
        if b in SLOT:
            target, symbol = SLOT[b]
            if not (k == 9 and d == -4 and symbol in s.name):
                raise AssertionError()
            if not (t.rel[b] == target and target in t.fde):
                raise AssertionError()
        elif b in (COPY, MOVE):
            if not (k == 9 and d == -4 and s.name == IMPORT[b]):
                raise AssertionError()
        elif b in (DROP, KEEP, RESUME):
            if not (k == 4 and d == -4):
                raise AssertionError()
            if not (s.name == ("_Unwind_Resume" if b == RESUME else funcs[b][1][0])):
                raise AssertionError()
        else:
            if not (k == 2 and (d == -4 or b in (0x4679d4,0x4679d8))):
                raise AssertionError()
        bindings.append([x, s.name or obj.sections[s["st_shndx"]].name, hex(b)])
    body = t.read(a,SIZES[a])
    accept = leaves["accepted"]
    if not (accept(a, fn[1], body, bindings)):
        raise AssertionError()
    if not (not accept(a, fn[1], body[1:], bindings)):
        raise AssertionError()
    if not (not accept(a, fn[1], t.read(a+1,len(body)), bindings)):
        raise AssertionError()
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        if not (not accept(a, fn[1], bad, bindings)):
            raise AssertionError()
    fields = base.rows_for(fn)
    metrics = base.byte_progress.compare(fn[1],body,fields)
    print(hex(a), metrics["raw_equal_bytes"], "raw", metrics["non_relocation_bytes"], "fixed", len(body), "total")
    return dict(start=a, end=t.fde[a], target=body.hex(), symbol=fn[0],
                target_sha256=sha(body), source_body_sha256=sha(fn[1]), relocations=fields,
                bindings=bindings, unwind=cfi, **metrics)


def sort_tables(t, funcs):
    obj, fn = funcs[SORT]
    primary = struct.pack("<5Q",128,120,136,152,136)
    secondary = struct.pack("<5Q",80,96,96,96,96)
    if not (primary == t.read(0x7be368,40) == t.read(0x7c9820,40)):
        raise AssertionError()
    if not (secondary == t.read(0x7c97f8,40)):
        raise AssertionError()
    for i, expected in [(1,primary),(2,secondary),(4,secondary),(5,primary)]:
        _, _, sym, addend = fn[2][i]
        if not (sym["st_value"] == 0 and addend == -4):
            raise AssertionError()
        if not (obj.bytes(sym["st_shndx"]) == expected == t.read(DEST[SORT][i],40)):
            raise AssertionError()
    table = fn[2][-1][2]["st_shndx"]
    if not (len(obj.bytes(table)) == 20 and len(obj.relocs[table]) == 5):
        raise AssertionError()
    targets = []
    for off in range(0,20,4):
        k, sym, d = obj.relocs[table][off]
        if not (k == 2 and sym["st_shndx"] == fn[3] and sym["st_value"] == 0):
            raise AssertionError()
        pc = SORT+d-off
        if not (SORT <= pc < t.fde[SORT]):
            raise AssertionError()
        if not (pc == 0x7c9dbc+struct.unpack("<i",t.read(0x7c9dbc+off,4))[0]):
            raise AssertionError()
        targets.append(hex(pc))
    return dict(primary=primary.hex(), secondary=secondary.hex(), branches=targets)


def trace(t, graph):
    rows = {}
    for a, expected in [(INSERT, [(0x42119d0,0x421204a), (0x434daa0,0x434db7f)]),
                        (RETAIN, [(INSERT,0x42122d6)]), (DEDUP, [(INSERT,0x42123b4)]),
                        (KEEP, [(RETAIN,0x3d986be), (RETAIN,0x3d98756)])]:
        if not (graph.referrers(a) == {p for p,_ in expected}):
            raise AssertionError()
        if not ([(p,x) for p in sorted(graph.referrers(a)) for b,k,x in graph.sites[p]
                if b == a and k == "call"] == expected):
            raise AssertionError()
        for parent, pc in expected:
            if not (t.read(pc,1) == b"\xe8" and resolve(t,pc+1) == a != resolve(t,pc+2)):
                raise AssertionError()
        rows[hex(a)] = [[hex(p), hex(t.fde[p]), hex(x), t.read(x,5).hex()] for p,x in expected]
    if not (t.read(0x4212047,3) == bytes.fromhex("4531c0")):
        raise AssertionError()
    if not (t.read(0x434db79,6) == bytes.fromhex("41b801000000")):
        raise AssertionError()
    code = t.read(INSERT,t.fde[INSERT]-INSERT)
    ops = v.instructions(code,INSERT)
    if not (ops[0x4212290].op_str == "0x42122f1" and ops[0x421238a].op_str == "0x4212446"):
        raise AssertionError()
    if not (ops[0x42123bd].op_str == "rbp, 9" and ops[0x42123e0].op_str == "rbp, 8"):
        raise AssertionError()
    if not (ops[0x4212446].op_str == "rax, 0x2710" and ops[0x421244c].mnemonic == "setae"):
        raise AssertionError()
    if not (graph.referrers(SORT) == {INSERT,0x424eb60}):
        raise AssertionError()
    links = []
    for parent, site, op, dest in [
        (INSERT,0x4212474,"call",SORT), (INSERT,0x4212486,"call",0x36e2350),
        (0x36e2350,0x36e2406,"call",0x3de7110), (0x3de7110,0x3de7275,"call",0x424eb60),
        (0x424eb60,0x424ebba,"jump",SORT)]:
        ptr, = [p for p,k,x in graph.sites[parent] if k == op and x == site]
        if not (t.rel.get(ptr,ptr) == dest):
            raise AssertionError()
        links.append([hex(parent),hex(t.fde[parent]),hex(site),op,hex(ptr),hex(dest)])
    return dict(sort_paths=links,incoming=rows, parent=code.hex(), instructions=[
        [hex(pc),op.mnemonic,op.op_str] for pc,op in ops.items()])


def register(rows, paths):
    evidence, source = [str(p.relative_to(ROOT)) for p in paths]
    pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    registry = load()
    groups = {FP:[], ALLOC:[], CORE:[]}
    for i,r in enumerate(rows):
        a = r["start"]
        window = dict(id=f"node115-evm-pool-filter-{a:x}", label=LABEL[a], target="node115",
                      component="evm", start=a, end=r["end"], target_body_sha256=r["target_sha256"],
                      source_kind="Rust 1.95.0 ThinLTO, layout probe",
                      boundary_basis="Complete FDE, STT_FUNC, incoming calls, CFI and operand checks",
                      evidence=evidence, source=dict(path=source, encoding="binary", offset=r["source_offset"],
                      length=r["bytes"], body_sha256=r["source_body_sha256"]),
                      relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        shard = FP if a == KEEP else CORE if a == SORT else ALLOC
        if a != KEEP:
            window["dependency"] = "rust-core" if a == SORT else "rust-alloc"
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


def delta(t, graph):
    """Apply the single EVM ownership proposal to the lookup inventory."""
    import csv
    from collections import Counter

    prev = LOOKUP/"members.tsv"
    with prev.open() as f:
        rows = {int(r["start"],16):r for r in csv.DictReader(f, delimiter="\t")}
    if not (len(rows) == 3614 and not rows.keys() & DEST.keys()):
        raise AssertionError()
    if not (rows[INSERT]["comparison"] == "open" and rows[INSERT]["proposal"] == "evm"):
        raise AssertionError()
    rows[INSERT].update(comparison="miss", evidence="records.json#parents")
    loc, _, anchors = closure.anchors(graph)
    rows[KEEP] = dict(start=hex(KEEP), end=hex(t.fde[KEEP]), proposal="evm",
                      comparison="reloc", evidence=f"node115-evm-pool-filter-{KEEP:x}",
                      raw_group="-", locations=closure.join(loc[KEEP]), anchors=closure.join(anchors[KEEP]),
                      referrers=len(graph.referrers(KEEP)), sample=hex(RETAIN))
    stats = {c:Counter(r["comparison"] for r in rows.values() if r["proposal"] == c)
             for c in closure.LANE}
    if not (stats["evm"] == dict(raw=170,reloc=349,open=60,miss=2)):
        raise AssertionError()
    if not (sum(sum(s.values()) for s in stats.values()) == len(rows) == 3615):
        raise AssertionError()
    return dict(baseline=sha(prev.read_bytes()), changes=[rows[a] for a in [KEEP,INSERT]],
                excluded={hex(a):"rust-core" if a == SORT else "rust-alloc"
                          for a in [RETAIN,DEDUP,SORT]}, split=stats, proposed=len(rows))


def main():
    if not __debug__:
        raise RuntimeError("requires assertions")
    t = base.Target()
    graphs = closure.Graph(t.raw, "--cache" in sys.argv)
    caller = trace(t, graphs)
    image = Image(t.raw)
    frames = {r["start"]:r for r in eh_frame_records(t.raw)[1] if r["start"] in DEST}
    hashes, first = objects("first")
    other, second = objects("second")
    if not (hashes == other):
        raise AssertionError()
    sort_hashes, special = objects("sort1")
    if not (sort_hashes == objects("sort2")[0] and SORT not in first):
        raise AssertionError()
    for a in (KEEP, RETAIN, DEDUP):
        if not (first[a][1][1] == special[a][1][1]):
            raise AssertionError()
    first[SORT] = special[SORT]
    parents = []
    for label, funcs, n in [("default",first,610), ("inline500",special,2532)]:
        parent = compare(t, INSERT, funcs[INSERT])
        if not (parent["result"] == "extent mismatch" and parent["length"] == n):
            raise AssertionError()
        fn = funcs[INSERT][1]
        names = [s.name for x,k,s,d in fn[2]]
        if not (all(funcs[a][1][0] in names for a in ((RETAIN, DEDUP) if label == "default" else (SORT, DEDUP, KEEP)))):
            raise AssertionError()
        parent.update(build=label, source=fn[1].hex(), fields=base.rows_for(fn))
        parents.append(parent)
    data = constants(t,first,"first")
    if not (data == constants(t,second,"second")):
        raise AssertionError()
    _, control = objects("control")
    miss = compare(t,RETAIN,control[RETAIN])
    if not (miss["result"] == "extent mismatch" and miss["length"] == 393):
        raise AssertionError()
    rows, blob = [], b""
    for a in DEST:
        rec = compare_one(t,image,frames,first,a)
        rec["source_offset"] = len(blob)
        blob += first[a][1][1]
        rows.append(rec)
    if not (len(blob) == 1865):
        raise AssertionError()
    doc = dict(target_sha256=base.SHA, inventory=delta(t,graphs), objects=hashes, sort_objects=sort_hashes, records=rows,
               parents=parents, sort_tables=sort_tables(t,first), constants=data, imports=imports(t),
               dependencies={hex(x):[hex(a),label] for x,(a,label) in SLOT.items()},
               drop_boundary=[hex(DROP),hex(t.fde[DROP])], control=miss, caller=caller)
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
    main()
