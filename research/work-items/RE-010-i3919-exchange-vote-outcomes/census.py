"""RE-010 #3919. Static outcome operation and vector clone comparison, node #115."""
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMMON = HERE.parent/"RE-010-i3919-exchange-scan-map/census.py"
spec = importlib.util.spec_from_file_location("scan_comparison", COMMON)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
WINDOW_PREFIX = "node115-i3919-vote-outcomes-"
OP, OTHER, TEMPLATE = 0x2ce2ce0, 0x2938c20, 0x2ce1160
NAMES, TEMPLATES, INSTANCES = 0x23220c0, 0x2322820, 0x2323090
LABELS = {OP: "OutcomeDeployOperation clone from exchange global vote tag 104",
          NAMES: "48-byte name and description vector clone",
          TEMPLATES: "152-byte outcome template vector clone",
          INSTANCES: "56-byte named template instance vector clone"}
EXTENTS = {OP: 3984, NAMES: 500, TEMPLATES: 266, INSTANCES: 684, TEMPLATE: 1070}
SWITCH = {OP: 0x60c02c, OTHER: 0x5fe058}
c.RELATIVE.update({0x64304c0: 0x4449e9, 0x64df830: 0x1680c10})
DIRECT = {
    OP: {525: ("BTreeMap", 0x245bab0), 740: ("PricedTemplateInstance", 0x2cead30),
         1390: ("BTreeMap", 0x245cd10), 1411: ("action..Template$", TEMPLATE),
         1782: ("alloc..vec..Vec", NAMES), 2439: ("PricedTemplateInstance", 0x2cead30),
         2459: ("alloc..vec..Vec", INSTANCES), 2553: ("action..Template$", TEMPLATE),
         2576: ("alloc..vec..Vec", TEMPLATES), 2691: ("VecDeque", 0x24f3f90),
         3533: ("BTreeMap", 0x247a8f0), 3921: ("action..Template$", 0x2c9fcd0),
         3942: ("PricedTemplateInstance", 0x2ca2c40),
         **{o: ("NameAndDescription", 0x2c820c0) for o in (3581, 3635, 3679, 3762, 3828, 3884, 3897)}},
    TEMPLATE: {622: ("BTreeMap", 0x2461590), 646: ("VecDeque", 0x24ed650),
               1027: ("NameAndDescription", 0x2c820c0), 1037: ("UnvalidatedTemplateRole", 0x2ca16d0)},
    NAMES: {488: ("NameAndDescription", 0x2300110)},
    TEMPLATES: {114: ("action..Template$", 0x2331270), 248: ("action..Template$", 0x2313d40)},
    INSTANCES: {415: ("BTreeMap", 0x245bab0), 456: ("VecDeque", 0x24f3f90),
                666: ("TemplateInstance", 0x22fbfa0)},
}
SUBSTITUTIONS = {0x2cead30: 0x2941180, TEMPLATE: 0x2938770, 0x2c820c0: 0x292e750,
                 0x2c9fcd0: 0x2932e60, 0x2ca2c40: 0x29338e0}
DIRECT[OTHER] = {o: (role, SUBSTITUTIONS.get(v, v)) for o, (role, v) in DIRECT[OP].items()}


def raw(im, address, length):
    p = im.offset(address)
    return im.blob[p:p+length]


def fields(a, ops):
    refs = [c.FREE, c.ALLOC, c.COPY, c.ERROR, c.RESUME, (9, "unwrap_failed", 0x64df830),
            (9, "panic_in_cleanup", 0x64df4c0)]
    require(set(DIRECT[a]) <= {o for o, *_ in ops}, "missing call")
    for off, k, _, sym in ops:
        if off in DIRECT[a]:
            role, dest = DIRECT[a][off]
            yield off, 4, role, dest
        elif k == 2 and off == 57 and a in SWITCH:
            yield off, 2, ".rodata.", SWITCH[a]
        elif k == 2:
            yield off, 2, "anon.", 0x64304c0
        else:
            ref, = [r for r in refs if r[1] in sym]
            yield off, *ref


def read_build(d):
    found, locs, jumps, sizes = {}, {}, [], {}
    for units in (9, 1):
        for obj in sorted((d/str(units)).glob("probe.vote_clones.*rcgu.o")):
            with obj.open("rb") as f:
                elf = c.ELFFile(f)
                tab = elf.get_section_by_name(".symtab")
                for s in tab.iter_symbols():
                    idx = s["st_shndx"]
                    if not isinstance(idx, int):
                        continue
                    n, length = s.name, s["st_size"]
                    if s["st_info"]["type"] == "STT_OBJECT" and length == 24 and "anon." in n:
                        locs[units, n] = (obj, idx)
                    if s["st_info"]["type"] != "STT_FUNC" or not length:
                        continue
                    sizes[units, n] = length
                    if "5clone17" not in n:
                        continue
                    if units == 9 and "action..OutcomeDeployOperation$" in n:
                        a = OP
                        jt = ".rodata."+n
                        require(elf.get_section_by_name(jt).data() == bytes(52), "table extent")
                        for r in elf.get_section_by_name(".rela"+jt).iter_relocations():
                            ref = tab.get_symbol(r["r_info_sym"])
                            require(r["r_info_type"] == 2 and ref["st_shndx"] == idx and
                                    ref["st_value"] == 0 and r["r_offset"] == 4*len(jumps), "table ref")
                            jumps.append(r["r_addend"]-r["r_offset"])
                    elif units == 9 and "action..Template$u20" in n:
                        a = TEMPLATE
                    elif units == 1 and "action..Rows$" in n:
                        a, = [v for v in (NAMES, INSTANCES, TEMPLATES) if EXTENTS[v] == length]
                    else:
                        continue
                    require(a not in found and EXTENTS[a] == length, "duplicate or changed length")
                    found[a] = c.read_symbol(elf, tab, s)
                    for off, k, _, name in found[a][2]:
                        if k == 2 and name.startswith(".data.rel.ro."):
                            locs[units, name] = (obj, elf.get_section_index(name))
    require(set(found) == set(EXTENTS) and len(jumps) == 13, "definitions")
    sizes_at_dest = {}
    locations = {}
    for a, func in found.items():
        units = 9 if a in (OP, TEMPLATE) else 1
        for o, k, _, name in func[2]:
            if o in DIRECT[a]:
                dest = DIRECT[a][o][1]
                if (units, name) in sizes:
                    sizes_at_dest[a, dest] = sizes[units, name]
                if dest == TEMPLATE:
                    require(name == found[TEMPLATE][0], "template call")
            elif k == 2 and o != 57:
                locations[units, name] = location(*locs[units, name])
    require(len(locations) == 2, "location count")
    return found, jumps, locations, sizes_at_dest


def location(obj, idx):
    with obj.open("rb") as f:
        elf = c.ELFFile(f)
        sec = elf.get_section(idx)
        r, = elf.get_section_by_name(".rela"+sec.name).iter_relocations()
        ref = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        start = ref["st_value"] + r["r_addend"]
        require((r["r_offset"], r["r_info_type"]) == (0, 1) and start >= 0, "file reference")
        return sec.data(), elf.get_section(ref["st_shndx"]).data()[start:start+91]


def unwind(im, row, cie, fde, table):
    start = row["start"]
    size = row["end"] - start
    require(fde[8:21] == struct.pack("<IIBI", 0, size, 4, 0), "FDE span and fields")
    placed = bytearray(fde)
    struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], start-row["fde"]-8)
    struct.pack_into("<i", placed, 17, row["lsda"]-row["fde"]-17)
    personality = bytearray(cie)
    require(cie[19:23] == bytes(4), "personality field")
    struct.pack_into("<i", personality, 19, 0x64efa28-row["cie"]-19)
    for key, expected in [("cie", personality), ("fde", placed)]:
        require(c.frame(im.blob, im.offset(row[key])) == expected, key)
    require(raw(im, row["lsda"], len(table)) == table, "complete exception table")
    require(table[:2] in (b"\xff\xff", b"\xff\x9b"), "encoding")
    at = 2
    if table[1] == 0x9b:
        delta, at = c.uleb(table, at, len(table))
        require(at+delta <= len(table), "type table")
    require(table[at] == 1, "call-site encoding")
    count, at = c.uleb(table, at+1, len(table))
    sites, end = [], at+count
    while at < end:
        site = []
        for _ in range(4):
            n, at = c.uleb(table, at, end)
            site.append(n)
        require(site[0]+site[1] <= size and site[2] < size, "call-site bounds")
        sites.append(site)
    require(at == end, "call-site size")
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_cie=personality.hex(),
                placed_fde=placed.hex(), lsda=table.hex(), sites=sites)


c.unwind = unwind


def links(im, rows):
    base, text = im.text_bytes()
    hits = []
    for op in (b"\xe8", b"\xe9"):
        p = text.find(op)
        while 0 <= p < len(text)-4:
            dest = base+p+5+struct.unpack_from("<i", text, p+1)[0]
            if dest in (*LABELS, OTHER, 0x2331270):
                parent, = [r for a, r in rows.items() if a <= base+p < r["end"]]
                hits.append(dict(site=base+p, opcode=op.hex(), destination=dest, parent=parent))
            p = text.find(op, p+1)
    require(len(hits) == 21 and rows[0x2bf00f0]["end"] == 0x2bf1e87, "xref bounds")
    dispatch = raw(im, 0x2bf04da, 37)
    branch = raw(im, 0x2bf0894, 58)
    require(dispatch.hex() == "488b8424f80000004883e814b94d000000480f43c8488d0562a0a1fd48630c884801c1ffe1",
            "tag switch")
    table = 0x2bf04f6+struct.unpack_from("<i", dispatch, 24)[0]
    entry = raw(im, table+4*(104-20), 4)
    require(table == 0x60a558 and table+struct.unpack("<i", entry)[0] == 0x2bf0894, "tag 104")
    require(branch.hex() == ("488db42400010000488dbc24f0010000e837240f00488d7c2408488db424f0010000"
                             "bab0000000ff1547ec8e0348c7042468000000e947fcffff")
            and 0x2bf08a9+struct.unpack_from("<i", branch, 17)[0] == OP, "176-byte copy")
    require(raw(im, 0x63f0a50, 6) == bytes.fromhex("ff2522d70f00"), "resume thunk")
    elf = c.ELFFile(c.BytesIO(im.blob))
    plt = elf.get_section_by_name(".rela.plt")
    r, = [v for v in plt.iter_relocations() if v["r_offset"] == 0x64ee178]
    require(r["r_info_type"] == 7 and not r["r_addend"] and
            elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == "_Unwind_Resume", "resume")
    print("direct candidates", len(hits), "vote tag 104 at 0x2bf08a4")
    return dict(hits=hits, dispatch=dispatch.hex(), branch=branch.hex(), entry=entry.hex(),
                slots=c.slots(im), resume=[0x63f0a50, 0x64ee178, "_Unwind_Resume"])


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet+"/bodies.bin", packet+"/census.json"
    windows = []
    require([r["start"] for r in records] == list(LABELS), "new windows only")
    for i, r in enumerate(records):
        a = r["start"]
        require(r["end"]-a == EXTENTS[a], "window size")
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), label=f"{LABELS[a]} ({a:#x})",
                            component="action-wire" if a == OP else "exchange",
                            dependency=None if a == OP else "rust-alloc",
                            target="node115", start=a, end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=EXTENTS[a], body_sha256=r["source_body_sha256"]),
                            source_kind=("Rust 1.95.0 derived Clone, MIT probe" if a == OP else
                                         "Rust 1.95.0 alloc slice::to_vec, bounded vector probe"),
                            boundary_basis="Complete #115 FDE, global vote xrefs, STT_FUNC and placed unwind",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


def main():
    first, second = map(Path, sys.argv[1:3])
    require(first.resolve() != second.resolve(), "separate builds")
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    functions, offsets, locs, sizes = build = read_build(first)
    require(build == read_build(second), "two builds")
    for loc, name in locs.values():
        require(loc == raw(im, 0x64304c0, 24) and name == raw(im, 0x4449e9, 91)
                and name.endswith(b"btree/map.rs\0"), "unwrap location")
    refs = links(im, rows)
    records, controls, bodies = [], [], bytearray()
    for a in [*LABELS, OTHER, TEMPLATE]:
        fn = functions[OP if a == OTHER else a]
        c.FIELDS[a] = list(fields(a, fn[2]))
        record = c.check(im, rows, a, fn)
        if a in SWITCH:
            table = SWITCH[a]
            expected = struct.pack("<13i", *(a+o-table for o in offsets))
            require(all(0 <= o < len(fn[1]) for o in offsets) and raw(im, table, 52) == expected, "switch")
            record["switch"] = dict(base=table, offsets=offsets, placed=expected.hex())
        mask = {i for o, *_ in fn[2] for i in range(o, o+4)}
        copies = []
        for b, r in rows.items():
            if r["end"]-b == len(fn[1]):
                p = im.offset(b)
                if all(i in mask or x == im.blob[p+i] for i, x in enumerate(fn[1])):
                    copies.append(hex(b))
        print("equal outside fields", copies)
        record["copies"] = copies
        if a in LABELS:
            record["source_offset"] = len(bodies)
            bodies.extend(fn[1])
            records.append(record)
        else:
            record["source_hex"] = fn[1].hex()
            controls.append(record)
    closure = []
    for (a, b), n in sorted(sizes.items()):
        m = rows[b]["end"]-b
        closure.append(dict(caller=a, callee=b, compiled=n, target=m))
        print("same-build callee", hex(a), hex(b), n, m)
    doc = dict(target_sha256=c.TARGET, records=records, controls=controls, links=refs,
               callee_sizes=closure, location=loc.hex(), filename=name.hex())
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[3:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
