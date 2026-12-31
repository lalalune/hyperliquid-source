"""RE-012 #3921. Compare both maxMarketOrderNtls FDEs in the same build."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
margin = runpy.run_path(str(HERE.parent / "RE-012-info-margin-rows-115/census.py"))
base, q, relocs, functions = (margin[k] for k in ("base", "q", "relocs", "functions"))
sha, require = q["sha"], q["require"]
WINDOW_PREFIX = "node115-info-market-ntls-"
NEW, COLLECT, TABLE = 0x2F16100, 0x2EE6460, 0x644428
ROOTS = {NEW: "Construct maxMarketOrderNtls chain", COLLECT: "Collect scaled maxMarketOrderNtls rows"}
LOC = {0x64613D8: 0x434776, 0x64613F0: 0x43EA6F}
MSG = (".rodata..Lanon.", 2, 0x64257C)
PANIC = ("9panic_fmt", 9, 0x64DF6B8)
PLAN = [MSG, (".data.rel.ro.", 2, 0x64613D8), PANIC, margin["ERROR"], margin["ALLOC"],
        margin["ERROR"], MSG, (".data.rel.ro.", 2, 0x64613F0), PANIC,
        *margin["CONVERT"] * 3, margin["GROW"], margin["FREE"], margin["RESUME"]]


def constructor(node, obj):
    elf, sec = obj["ntls"]
    raw, target = sec.data(), node.code(NEW)
    require(len(raw) == len(target) == 98, "constructor extent")
    first, last, call = relocs(elf, sec.name)
    require(first[2] == last[2] and first[4]["st_shndx"] == last[4]["st_shndx"]
            and first[4]["st_value"] == last[4]["st_value"] == 0, "single base")
    require(first[2].startswith(".rodata.") and "spec_from_iter_nested" in call[2], "symbols")
    require(call[2] in obj, "same build")
    fields = []
    for r, expected in zip((first, last, call), [(58, 2, -4, TABLE), (70, 2, 44, TABLE),
                                                (85, 4, -4, COLLECT)], strict=True):
        off, kind, name, add, _ = r
        require((off, kind, add) == expected[:3] and raw[off:off+4] == bytes(4), "RELA")
        fields.append(dict(offset=off, symbol=name, kind=kind, addend=add, dest=hex(expected[3])))
    placed = base["place"](NEW, raw, fields)
    require(placed == target, "constructor placement")
    for i, f in enumerate(fields):
        bad = fields.copy()
        bad[i] = dict(f, dest=hex(int(f["dest"], 16) + 1))
        require(base["place"](NEW, raw, bad) != target, "shifted edge")
    table = elf.get_section(first[4]["st_shndx"]).data()
    require(table == node.read(TABLE, 48, ".rodata"), "base rows")
    count = sum(x == y for x, y in zip(raw, target, strict=True))
    print(f"{NEW:#x} {count}/98 raw, 3 fields, 98/98 placed")
    return dict(symbol="ntls", fde=node.frame(NEW), fields=fields, raw=raw.hex(),
                end=hex(NEW + 98), table=table.hex(), placed=placed.hex(), target=target.hex(),
                raw_sha256=sha(raw), target_sha256=sha(target), raw_equal=count,
                placed_equal=len(target), unwind=base["unwind"](node, elf, sec, NEW)), call[2]


def data(node, elf, sec):
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    slots = {**LOC, PANIC[2]: 0x1680E80, 0x64E6D80: NEW}
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "RELATIVE")
    call = node.read(0x29763D4, 6, ".text")
    require(call[:2] == b"\xff\x15" and 0x29763DA + struct.unpack("<i", call[2:])[0] == 0x64E6D80,
            "dispatcher edge")
    refs = [s for _, k, _, _, s in relocs(elf, sec.name) if k == 2]
    for sym in refs[0], refs[2]:
        require(elf.get_section(sym["st_shndx"]).data() == node.read(MSG[2], 17, ".rodata")
                == b"capacity overflow", "overflow text")
    locs = {}
    for sym, (addr, path) in zip((refs[1], refs[3]), LOC.items(), strict=True):
        loc = elf.get_section(sym["st_shndx"])
        (off, kind, _, add, name), = relocs(elf, loc.name)
        require((off, kind, sym["st_value"]) == (0, 1, 0), "location pointer")
        require(loc.data() == node.read(addr, 24, ".data.rel.ro"), "location record")
        ptr, size, line, col = struct.unpack("<QQII", loc.data())
        start = name["st_value"] + add
        text = elf.get_section(name["st_shndx"]).data()[start:start+size]
        require(ptr == 0 and text == node.read(path, size, ".rodata"), "source path")
        locs[hex(addr)] = [text.decode(), line, col, loc.data().hex()]
    pool = margin["constants"](elf, sec)
    require(pool == margin["POOL"] == {a: node.read(a, len(v), ".rodata")
                                        for a, v in pool.items()}, "conversion constants")
    return dict(slots=slots, locations=locs, pool={hex(a): v.hex() for a, v in pool.items()},
                dispatcher=node.frame(0x29738E0), call=call.hex(), runtime=base["bindings"](node))


def controls(folder, rows, collector):
    obj = functions(folder)
    elf, sec = obj["ntls"]
    table, _, call = relocs(elf, sec.name)
    head = elf.get_section(table[4]["st_shndx"]).data()
    differences = lambda x, y: [i for i, (a, b) in enumerate(zip(x, bytes.fromhex(y), strict=True)) if a != b]
    delta = differences(sec.data(), rows[NEW]["raw"])
    require(len(delta) == 1 and sec.data()[delta[0]] == 1 and
            struct.pack("<Q", 500_000_000_001) in sec.data(), "tail control")
    require(differences(head, rows[NEW]["table"]) == [8], "head control")
    e, s = obj[call[2]]
    require(s.data().hex() == rows[COLLECT]["raw"], "collector unchanged")
    pool = margin["constants"](e, s)
    require(pool == {**margin["POOL"], 0x4599A0: struct.pack("<d", 1e5)}, "scale control")
    require(call[2] == collector, "same collector symbol")
    print("changed table +8, tail", delta, "and divisor only, collector body unchanged")
    return dict(head=head.hex(), tail=sec.data().hex(), offsets=delta, divisor=pool[0x4599A0].hex())


def census(build):
    node = q["Image"](q["NODE"])
    obj = functions(build / "rows")
    rows = {}
    rows[NEW], name = constructor(node, obj)
    elf, sec = obj[name]
    rows[COLLECT] = base["compare"](node, elf, sec, COLLECT, (820, name, PLAN))
    rows[COLLECT]["symbol"] = name
    links = data(node, elf, sec)
    helpers = []
    previous = rows[COLLECT]
    for va in (0x2EF3770, 0x2EF3680):
        symbol, = [f["symbol"] for f in previous["fields"] if int(f["dest"], 16) == va]
        previous = base["compare"](node, *obj[symbol], va, margin["PLAN"][va])
        helpers.append(dict(previous, symbol=symbol))
    negative = controls(build / "changed", rows, name)
    blob = bytearray()
    for va, row in rows.items():
        raw = bytes.fromhex(row["raw"])
        require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"], "exact CFI")
        mask = {i for f in row["fields"] for i in range(f["offset"], f["offset"]+4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                         enumerate(zip(node.code(a), raw, strict=True)))]
        require(matches == [va], "ambiguous body")
        require(base["place"](va, bytes([raw[0] ^ 1]) + raw[1:], row["fields"]) != node.code(va),
                "opcode control")
        print(hex(va), "unique among", len(spans), "same-size FDEs")
        row.update(start=va, end=int(row["end"], 16), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=list(map(hex, matches)))
        blob.extend(raw)
    deps = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=list(rows.values()), helpers=helpers,
               bindings=links, negative=negative,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "checked CFI, LSDA, data and edge controls")
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, maxMarketOrderNtls call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
