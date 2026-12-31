"""Static comparison of the perpetual metadata clone and margin tables. MIT."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-i3919-perp-meta-clone-"
A, TREE = 0x2cd3b70, 0x2469120
DEQUE, DROP, ROWS = 0x24ef570, 0x2c8d9e0, 0x2ca6780
TABLE, OTHER, MAP = 0x2438d90, 0x1c5e6c0, 0x24303c0


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet+"/bodies.bin", packet+"/census.json"
    fields = [(A, 391, "PerpMeta clone in exchange begin-block and trading"),
              (TREE, 2025, "BTreeMap clone_subtree for margin table IDs and 64-byte tables")]
    if [(r["start"], r["end"]-r["start"]) for r in records] != [(a, n) for a, n, _ in fields]:
        raise ValueError("PerpMeta and margin table tree only")
    windows = []
    for i, (a, n, label) in enumerate(fields):
        r = records[i]
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="assets", target="node115",
                            dependency=None if a == A else "rust-alloc",
                            label=f"{label} ({a:#x})", start=a, end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=n, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0, MIT PerpMeta and BTreeMap probe",
                            boundary_basis="Full FDE, STT_FUNC, exchange call sites and placed CIE/FDE/LSDA",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})



def read_build(out):
    pool, data = {}, {}
    for path in sorted((out/"meta").glob("trial.trial.*.rcgu.o")):
        with path.open("rb") as file:
            elf = c.ELFFile(file)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if not isinstance(s["st_shndx"], int):
                    continue
                if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                    if s["st_size"] in (391, 2025, 1329, 110, 120, 74, 280, 371, 982, 1375):
                        require(s.name not in pool, "multiple definitions")
                        pool[s.name] = c.read_symbol(elf, tab, s)
                section = elf.get_section(s["st_shndx"])
                name = s.name or section.name
                if "anon." not in name:
                    continue
                rec = section.data()
                rel = elf.get_section_by_name(".rela"+section.name)
                if rel and len(rec) == 24:
                    ref, = rel.iter_relocations()
                    filename = tab.get_symbol(ref["r_info_sym"])
                    require((ref["r_offset"], ref["r_info_type"], ref["r_addend"]) == (0, 1, 0), "Location")
                    start = filename["st_value"]
                    data[name] = (rec, elf.get_section(filename["st_shndx"]).data()[start:start+struct.unpack_from("<Q",rec,8)[0]])
                elif not rel:
                    data[name] = (rec, None)
    root, = [v for k, v in pool.items() if "9duplicate17" in k]
    functions = {A: root}
    def follow(a, offset):
        sym, = [s for o, k, d, s in functions[a][2] if (o, k, d) == (offset, 4, -4)]
        return pool[sym]
    for src, offset, target in [(A, 70, TREE), (A, 84, DEQUE), (A, 358, DROP), (A, 379, ROWS),
                                (TREE, 1840, TABLE), (TREE, 1954, OTHER), (TREE, 1967, MAP)]:
        functions[target] = follow(src, offset)
    for offset in (60, 577):
        require(follow(TREE, offset) == functions[TREE], "recursive clone")
    for offset, target in [(1939, TABLE), (1988, OTHER), (2001, MAP)]:
        require(follow(TREE, offset) == functions[target], "shared cleanup")
    literals = {s: data[s] for f in functions.values() for _, k, _, s in f[2] if k == 2}
    gaps = {0x23225a0: follow(A, 26), 0x2466d20: follow(TREE, 344), 0x24ebd00: follow(TREE, 384)}
    require(follow(TREE, 1132) == gaps[0x2466d20] and follow(TREE, 1191) == gaps[0x24ebd00], "inner calls")
    return functions, (literals, gaps)


def bindings(a):
    return json.loads((HERE/"bindings.json").read_text())[hex(a)]


def raw(im, a, size):
    start = im.offset(a)
    return im.blob[start:start+size]


def check(im, row, fn):
    a = row["start"]
    name, body, ops, cie, fde, lsda = fn
    target = raw(im, a, row["end"]-a)
    refs = bindings(a)
    require(len(ops) == len(refs) and len(body) == len(target), "extent")
    masks = [dict(offset=o, width=4, kind=k, addend=d) for o, k, d, _ in ops]

    def valid(blob, operands):
        placed = bytearray(body)
        for (o, k, d, s), (i, kind, role, dest) in zip(operands, refs, strict=True):
            addend = -4
            if (o, k, d) != (i, kind, addend) or role != s or body[o:o+4] != bytes(4):
                return False
            struct.pack_into("<i", placed, o, dest+d-a-o)
        return placed == blob

    require(valid(target, ops), "placement "+hex(a))
    require(not valid(target[:-1], ops) and not valid(target+b"x", ops), "extent mutation")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "corruption")
    for i, (o, k, d, s) in enumerate(ops):
        for bad in [(o, k, d, "wrong"), (o, k, d+1, s)]:
            require(not valid(target, ops[:i]+[bad]+ops[i+1:]), "operand mutation")
    stats = c.compare(body, target, masks)
    common, placed = bytearray(cie), bytearray(fde)
    require(fde[8:12] == bytes(4) and struct.unpack_from("<IB", fde, 12) ==
            (len(body), 4 if lsda else 0), "frame extent")
    struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], a-row["fde"]-8)
    if lsda:
        require(lsda == raw(im, row["lsda"], len(lsda)), "exception table")
        struct.pack_into("<i", placed, 17, row["lsda"]-row["fde"]-17)
        struct.pack_into("<i", common, 19, 0x64efa28-row["cie"]-19)
    else:
        require(row["lsda"] is None, "unexpected LSDA")
    actual = c.frame(im.blob, im.offset(row["fde"]))
    require(common == c.frame(im.blob, im.offset(row["cie"])), "CIE")
    require(actual == placed, "FDE "+hex(a)+" "+str((len(actual),len(placed))))
    print(hex(a), "raw", stats["raw_equal_bytes"], "outside", stats["equal_non_relocation_bytes"],
          "placed", len(body), "CIE FDE target-FDE LSDA", len(cie), len(fde), len(actual), len(lsda))
    return dict(start=a, end=row["end"], symbol=name, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=stats,
                operands=ops, relocations=masks, fields=refs, row=row, cie=cie.hex(), fde=fde.hex(),
                placed_cie=common.hex(), placed_fde=placed.hex(), actual_fde=actual.hex(), lsda=lsda.hex(),
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


if __name__ == "__main__":
    path = Path.cwd()/"research/work-items/RE-010-i3919-exchange-scan-map/census.py"
    spec = importlib.util.spec_from_file_location("scan", path)
    c = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c)
    require = c.require
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    one, two = map(Path, sys.argv[1:3])
    functions, boundary = read_build(one)
    require(one.resolve() != two.resolve() and (functions, boundary) == read_build(two), "rebuild")
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    results = {a: check(im, rows[a], fn) for a, fn in functions.items()}
    literals, gaps = boundary
    relative = im.relative()
    locations = {}
    for a in (A, TREE):
        for _, kind, name, addr in bindings(a):
            if kind != 2:
                continue
            record, path = literals[name]
            if path is None:
                require(raw(im, addr, len(record)) == record, "assertion text")
            else:
                require(raw(im, addr, 24)[8:] == record[8:] and record[:8] == bytes(8)
                        and raw(im, relative[addr], len(path)) == path, "panic location "+hex(addr))
                c.RELATIVE[addr] = relative[addr]
            locations[hex(addr)] = dict(data=record.hex(), path=path.decode() if path else None)
    c.RELATIVE.update({0x64df4c0: 0x1680cab, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10})
    copies = {}
    for start, twin in [(A, 0x564cf40), (TREE, 0x520e5f0)]:
        _, body, ops, *_ = functions[start]
        offsets = {i for o, *_ in ops for i in range(o, o+4)}
        matches = {}
        for a, row in rows.items():
            if row["end"]-a != len(body):
                continue
            data = raw(im, a, len(body))
            if all(i in offsets or v == data[i] for i, v in enumerate(body)):
                dest = [a+o+4+struct.unpack_from("<i", data, o)[0] for o, *_ in ops]
                matches[a] = dict(row=row, destinations=dest)
        require(set(matches) == {start, twin}, "duplicate set")
        copies[start] = matches
        print("copies", list(map(hex, matches)))
    expect = {A: [0x2be0843, 0x2c3019e], TREE: [0x246915b, 0x2469360, 0x2cd3bb5],
              0x564cf40: [0x54aabf3, 0x54b7613, 0x557075f, 0x5571f6e],
              0x520e5f0: [0x520e62b, 0x520e830, 0x564cf85, 0x5b45f47]}
    observed = {a: [] for a in expect}
    base, text = im.text_bytes()
    for op in (bytes([232]), bytes([233])):
        i = text.find(op)
        while 0 <= i < len(text)-4:
            a = base+i+5+struct.unpack_from("<i", text, i+1)[0]
            if a in expect:
                require(op == bytes([232]), "jump")
                observed[a].append(base+i)
            i = text.find(op, i+1)
    require(observed == expect, "direct call candidates")
    callers = []
    for dest, sites in observed.items():
        for site in sites:
            parent, = [r for r in rows.values() if r["start"] <= site < r["end"]]
            callers.append(dict(site=site, parent=parent, to=dest, context_start=site-24,
                                context=raw(im, site-24, 64).hex()))
    require([v["parent"]["start"] for v in callers[:2]] == [0x2bdf8f0, 0x2c300a0], "callers")
    negative = {}
    for a, (sym, code, ops, *_) in gaps.items():
        n = rows[a]["end"]-a
        require(len(code) != n, "revisit negative comparison")
        print("open", hex(a), len(code), "target", n)
        negative[a] = dict(symbol=sym, compiled=code.hex(), operands=ops, target=raw(im, a, n).hex(), row=rows[a])
    body, records = b"", []
    for a in (A, TREE):
        row = results.pop(a)
        row["source_offset"] = len(body)
        records.append(row)
        body += functions[a][1]
    for a, rec in results.items():
        rec["source_hex"] = functions[a][1].hex()
    direct = {d for a in functions for _, k, _, d in bindings(a) if k == 4 and d != 0x63f0a50}
    doc = dict(target_sha256=c.TARGET, records=records, controls=results, negative=negative,
               copies=copies, callers=callers, locations=locations, slots=c.slots(im),
               unresolved=[rows[a] for a in sorted(direct-functions.keys())])
    for p, data in [(HERE/"bodies.bin", body), (HERE/"census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[3:] == ["--save"]:
            p.write_bytes(data)
        require(p.read_bytes() == data, "archive "+p.name)
