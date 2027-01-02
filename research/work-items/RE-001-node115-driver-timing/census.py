"""RE-001 #3929 | #115 driver sampler. Static ELF replay only. MIT."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = ["tools", str(HERE.parent / "RE-001-node115-consensus-timeout-chain")]
from byte_progress import compare
import compare_chain as c

WINDOW_PREFIX = "node115-driver-timing-"
SHARD = "research/byte-windows/fp-node-runtime.json"
CTOR, DISPLAY, DROP, WRITER = 0x51c9cb0, 0x5616320, 0x51c4410, 0x51c3960
COPY, FREE, CLEAN, RESUME = 0x64df508, 0x64df4a0, 0x64df4c0, 0x63f0a50
FORMAT, OBSERVE, DAILY, PAD = 0x64df6e8, 0x64e1020, 0x64e0f98, 0x64df720
ONE, SHORT = 0x4592b0, 0x459a88
SLOTS = {FREE: 0x635de30, CLEAN: 0x1680cab, FORMAT: 0x141e3a0, OBSERVE: 0x1548bb0,
         DAILY: 0x1546700, PAD: 0x167fa70}
LINKS = {
    CTOR: [DISPLAY, 0x44cbea, FORMAT, ONE, OBSERVE, 0x430c15, FORMAT, ONE, OBSERVE,
           0x440603, FORMAT, SHORT, OBSERVE, COPY, 0x442559, FORMAT, DAILY, COPY,
           *([FREE]*5), DROP, FREE, DROP, FREE, DROP, FREE, RESUME, CLEAN],
    DROP: [FREE]*3 + [WRITER]*3 + [RESUME, CLEAN],
    DISPLAY: [PAD],
}
DATA = {ONE: struct.pack("<d", 1.), SHORT: struct.pack("<d", 0.06)}
for va, label in zip((0x44cbea, 0x430c15, 0x440603, 0x442559),
                     (b"_block_duration", b"_backlog_from_node", b"_begin_block_to_commit", b"_block_times")):
    DATA[va] = bytes([192, len(label)]) + label + b"\0"


def imports(elf):
    result = {}
    for name in (".rela.dyn", ".rela.plt"):
        rel = elf.get_section_by_name(name)
        syms = elf.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            if r["r_info_type"] in (6, 7) and not r["r_addend"]:
                result[r["r_offset"]] = (r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name)
    return result


def fetch(elf, a, n):
    off, = elf.address_offsets(a, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def plt(elf, addr, names):
    call = fetch(elf, addr, 6)
    if not (call[:2] == b"\xff\x25"):
        raise AssertionError()
    if not (names[c.dest(call, addr, 2)] == (7, "_Unwind_Resume")):
        raise AssertionError()


def select(root):
    picked = {}
    for path in sorted(root.glob("timing.timing.*rcgu.o")):
        obj = c.load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for key, tag in [(CTOR, "timing"), (DISPLAY, "core..fmt..Display$GT$3fmt"),
                             (DROP, "drop_in_place$LT$timing..Observer"),
                             (WRITER, "drop_in_place$LT$node115_base..daily_liner..DailyLiner")]:
                if (sym.name == tag if key == CTOR else tag in sym.name):
                    sec = obj.get_section(sym["st_shndx"])
                    if not (key not in picked and sec.name == ".text." + sym.name):
                        raise AssertionError()
                    if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size):
                        raise AssertionError()
                    picked[key] = obj, sec
    return picked


def run(root):
    if not (__debug__):
        raise AssertionError()
    img = c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data) == c.SHA):
        raise AssertionError()
    print("node 115", c.SHA)
    ends = dict(c.load_fdes(img.data))
    frames = {r["start"]: r for r in c.eh_frame_records(img.data)[1] if r["start"] in LINKS}
    if not (all(img.relative[p] == a and a in ends for p, a in SLOTS.items())):
        raise AssertionError()
    node = c.load(c.TARGET)
    symbols = imports(node)
    if not (symbols[COPY] == (6, "memcpy")):
        raise AssertionError()
    plt(node, RESUME, symbols)
    negative = select(root/"1")[CTOR][1].data()
    if not (len(negative) == 807):
        raise AssertionError()
    parts = select(root/"2")
    linked = c.load(root/"2/libtiming.so")
    funcs = {s.name: (s["st_value"], s["st_size"]) for s in linked.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    placed = {a: funcs[sec.name[6:]][0] for a, (_, sec) in parts.items()}
    dynamic = imports(linked)
    local = {r["r_offset"]: r["r_addend"] for r in linked.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8}
    print("one-unit constructor", len(negative), "writer linked/target",
          parts[WRITER][1].data_size, ends[WRITER]-WRITER)
    records = []
    for a, refs in LINKS.items():
        obj, sec = parts[a]
        b = sec.data()
        pc = placed[a]
        if not (funcs[sec.name[6:]] == (pc, len(b)) and ends[a] == a + len(b)):
            raise AssertionError()
        t = c.read(img, a, len(b))
        y = fetch(linked, pc, len(b))
        fields = []
        for (o, k, add, name), d in zip(c.raw(obj, sec)["fields"], refs, strict=True):
            if not (add == -4 and b[o:o+4] == bytes(4) and c.dest(t, a, o) == d):
                raise AssertionError()
            x = c.dest(y, pc, o)
            if d in DATA:
                if not (k == 2 and (name.startswith(".Lanon") or name.startswith(".LCPI"))):
                    raise AssertionError()
                n = len(DATA[d])
                if not (c.read(img, d, n) == DATA[d] == fetch(linked, x, n)):
                    raise AssertionError()
            elif d in parts:
                if not (k == (2 if d == DISPLAY else 4)):
                    raise AssertionError()
                if not (name.removeprefix(".text.") == parts[d][1].name[6:] and x == placed[d]):
                    raise AssertionError()
            elif d == RESUME:
                if not (k == 4 and name == "_Unwind_Resume"):
                    raise AssertionError()
                plt(linked, x, dynamic)
            elif d in (OBSERVE, DAILY, COPY):
                if not (k == 9 and name == {OBSERVE:"observe", DAILY:"daily", COPY:"memcpy"}[d]):
                    raise AssertionError()
                if not (dynamic[x] == (6, name)):
                    raise AssertionError()
            else:
                if not (k == 9 and {PAD:"Formatter3pad", CLEAN:"panic_in_cleanup",
                                   FREE:"_rjem_sdallocx", FORMAT:"format_inner"}[d] in name):
                    raise AssertionError()
                if not (local[x] == funcs[name][0]):
                    raise AssertionError()
            fields.append(dict(offset=o, kind=k, addend=add, symbol=name, node=d, linked=x))
        metrics = compare(b, t, fields)
        if not (metrics["relocation_qualified"] and compare(y, t, fields)["relocation_qualified"]):
            raise AssertionError()
        if not (all(not compare(b, t, fields[:i]+fields[i+1:])["relocation_qualified"] for i in range(len(fields)))):
            raise AssertionError()
        mask = {f["offset"]+i for f in fields for i in range(4)}

        def vector(z, start):
            return [c.dest(z, start, f["offset"]) for f in fields]

        def fixed(z):
            return len(z) == len(b) and all(i in mask or z[i] == v for i,v in enumerate(b))

        def valid(z):
            return fixed(z) and vector(z,a) == refs

        if not (valid(t) and not valid(t[:-1]) and not valid(t+b"\0")):
            raise AssertionError()
        for i,x in enumerate(t):
            if not (not valid(t[:i]+bytes([x^1])+t[i+1:])):
                raise AssertionError()
        hits = [[p, *vector(z,p)] for p,e in ends.items() if e-p == len(t) and fixed(z:=c.read(img,p,len(t)))]
        bound = [p for p,*dest in hits if dest == refs]
        if not (a in bound):
            raise AssertionError()
        if a == CTOR:
            if not (bound == [CTOR] and not valid(negative)):
                raise AssertionError()
        unwind = c.unwind(img, obj, sec, frames[a])
        raw = sum(i==j for i,j in zip(y,t))
        print(hex(a), len(t), metrics["raw_equal_bytes"], raw, metrics["non_relocation_bytes"],
              len(fields), len(hits), len(bound), len(unwind["lsda_hex"])//2, unwind["same_fixed"])
        records.append(dict(start=a, end=ends[a], symbol=sec.name[6:], linked=pc, linked_hex=y.hex(),
                            source=b.hex(), target=t.hex(), comparison=metrics, linked_raw=raw,
                            relocations=fields, fixed_hits=hits, bound=bound, unwind=unwind))
    records[0].update(source_offset=0, source_body_sha256=c.sha(parts[CTOR][1].data()))
    return dict(target=c.SHA, records=records, slots=SLOTS, data={k:v.hex() for k,v in DATA.items()},
                one_unit=negative.hex(), writer=[placed[WRITER],parts[WRITER][1].data_size,WRITER,ends[WRITER]])



def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    if not (r["start"] == CTOR and r["end"] == 0x51c9fc5 and r["bound"] == [CTOR]):
        raise AssertionError()
    if not (r["comparison"]["relocation_qualified"] and c.sha(bytes.fromhex(r["source"])) == bodies_sha):
        raise AssertionError()
    path = str(HERE.relative_to(ROOT))
    binary, doc = path+"/bodies.bin", path+"/census.json"
    row = dict(id=WINDOW_PREFIX+"51c9cb0", target="node115", component="node-runtime",
               label="Fast and slow ABCI latency sampler constructor (0x51c9cb0)",
               source_kind="Rust 1.95.0 ThinLTO object, constructor ABI probe",
               boundary_basis="Entire FDE, both calling drivers, STT_FUNC, LSDA and .rela.text",
               start=CTOR, end=r["end"], evidence=doc, target_body_sha256=c.sha(bytes.fromhex(r["target"])),
               source=dict(path=binary, encoding="binary", offset=0, length=789, body_sha256=bodies_sha),
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={binary:bodies_sha, doc:census_sha})


def register_shard():
    # As in RE-001-node115-filtered-row-sets, use the checked census delta,
    # then move only its newly registered row into the component shard.
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    old = json.loads(index.read_text())
    if not (SHARD in old["shards"]):
        raise AssertionError()
    if not (not any(r["id"].startswith(WINDOW_PREFIX) for r in old["windows"])):
        raise AssertionError()
    register(HERE)
    registry = json.loads(index.read_text())
    row = registry["windows"].pop()
    if not (row["start"] == CTOR and registry["windows"] == old["windows"]):
        raise AssertionError()
    shard = ROOT/SHARD
    doc = json.loads(shard.read_text())
    doc["windows"].append(row)
    shard.write_text(json.dumps(doc, separators=(",", ":"))+"\n")
    index.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False)+"\n")


if __name__ == "__main__":
    doc = run(Path(sys.argv[1]))
    files = {"census.json": (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode(),
             "bodies.bin": bytes.fromhex(doc["records"][0]["source"])}
    for name, data in files.items():
        if "--write" in sys.argv:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
    if "--register" in sys.argv:
        register_shard()
