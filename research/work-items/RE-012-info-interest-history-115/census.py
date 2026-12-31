"""RE-012 #3921. Compare the #115 aqav2InterestHistory array and its date formatting path."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
arrays = runpy.run_path(str(HERE.parent / "RE-012-info-array-writers-115/census.py"))
amount = runpy.run_path(str(HERE.parent / "RE-012-info-amount-chain-115/census.py"))
margin, base, q, relocs, sha, require, GROW = (
    arrays[k] for k in ("margin", "base", "q", "relocs", "sha", "require", "GROW"))
WINDOW_PREFIX = "node115-info-interest-history-"
SEQ, DATE, VALUE, FMT = 0x2EB7720, 0x2EAC0B0, 0x2F14150, 0x2F018C0
ROOTS = {SEQ: "aqav2InterestHistory JSON date and supply pairs, stride 40"}
KEY = ("collect_str17", 4, DATE)
PANIC, FREE, RESUME = (margin[k] for k in ("PANIC", "FREE", "RESUME"))
WRITE = ("fmt5write", 9, 0x64DF6F0)
DROP = ("drop_in_place", 4, 0x2ECAEF0)
VT = ("anon.", 2, 0x6460BA8)
TEXT = ("27format_escaped_str_contents", 4, 0x2ECABD0)
ENTRY = ("serialize_entry", 4, 0x2EBFD30)
METHODS = [(0, 0x2ECAEE0), (24, 0x2ECAE00), (32, 0x2ECAE10), (40, 0x2ECAEC0)]
PLAN = {
    SEQ: (2782, "collect_seq17", [KEY, ("ser..Supply", 4, VALUE), KEY] +
          [GROW] * 10 + PANIC[:2] * 3 + PANIC[2:]),
    DATE: (306, KEY[0], [
        ("Display", 2, FMT), VT, ("anon.", 2, 0x43B857), WRITE, DROP, GROW,
        ("Error2io", 9, 0x64E13C8), GROW, ("anon.", 2, 0x6408E9), ("anon.", 2, 0x6460BD8),
        ("expect_failed", 9, 0x64DF770), DROP, RESUME, ("panic_in_cleanup", 9, 0x64DF4C0)]),
    FMT: (15, "Display", [("chrono..naive..date..NaiveDate", 9, 0x64E1158)]),
    VALUE: (335, "ser..Supply", [
        ("anon.", 2, 0x6442C7), ENTRY, ("anon.", 2, 0x6442D1), ENTRY,
        ("anon.", 2, 0x458F38), ENTRY, ("anon.", 2, 0x6442DE), ("serialize_entry", 4, 0x2EBC090),
        ("anon.", 2, 0x6440F5), ("extend_from_slice", 4, 0x2EE9E50), ("6syntax", 9, 0x64E0B08), GROW]),
    0x2EE9E50: (106, "extend_from_slice", [margin["COPY"], GROW]),
    DROP[2]: (211, DROP[0], [FREE] * 4 + [RESUME]),
    0x2ECAEE0: (9, "drop_in_place", [DROP]),
    0x2ECAE00: (16, "write_str", [TEXT]),
    0x2ECAE10: (162, "write_char", [TEXT]),
    0x2ECAEC0: (19, "write_fmt", [VT, WRITE]),
    **{a: amount["PLAN"][a] for a in (TEXT[2], GROW[2], 0x2EF3680)},
}


def sequence(obj):
    elf, sec = obj["supply"]
    (_, kind, name, add, _), = relocs(elf, sec.name)
    require((kind, add) == (4, -4) and "collect_seq17" in name, "supply edge")
    return name


def compare(node, obj):
    names, rows = {SEQ: sequence(obj)}, {}
    for va, probe in PLAN.items():
        name = names[va]
        require(probe[1] in name, "callee")
        elf, sec = obj[name]
        row = base["compare"](node, elf, sec, va, probe)
        row["symbol"] = name
        rows[va] = row
        for f in row["fields"]:
            dest = int(f["dest"], 16)
            if dest in PLAN:
                require(names.setdefault(dest, f["symbol"]) == f["symbol"], "split helper")
        if va == DATE:
            ref = list(relocs(elf, sec.name))[1][-1]
            table = elf.get_section(ref["st_shndx"])
            require(ref["st_value"] == 0 and table.data() == node.read(VT[2], 48, ".data.rel.ro")
                    == struct.pack("<6Q", 0, 24, 8, 0, 0, 0), "vtable layout")
            for (off, k, sym, add, _), (expected, addr) in zip(relocs(elf, table.name), METHODS, strict=True):
                require((off, k, add) == (expected, 1, 0), "method pointer")
                names[addr] = sym
    require(rows[DATE]["fields"][1]["symbol"] == rows[0x2ECAEC0]["fields"][0]["symbol"], "vtable")
    require("Debug" in rows[FMT]["fields"][0]["symbol"], "date formatter")
    return rows


def data(node, folder, obj, rows):
    slots = {0x64E13D8: 0x946DCC, 0x64E13E0: 0x946ECC, 0x64DF830: 0x1680C10,
             0x64E1158: 0x1628BC0, 0x64DF4C0: 0x1680CAB, 0x64DF6F0: 0x1680500,
             0x64DF770: 0x1680BD0, 0x64E0B08: 0x5C54800, 0x64E13C8: 0x5C54780,
             0x6460BD8: 0x449AD3, **{VT[2] + off: addr for off, addr in METHODS},
             **dict.fromkeys(margin["LOCS"], 0x43A956)}
    ESCAPE = TEXT[2]
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "relative slots")
    pool = {}
    tables = amount["objects"](folder)
    for edge, n in zip(rows[ESCAPE]["fields"][:2], [256, 16], strict=True):
        a = slots[int(edge["dest"], 16)]
        raw = tables[edge["symbol"]][1].data()
        require(node.read(a, n, ".rodata") == raw, "escape tables")
        pool[hex(a)] = raw.hex()

    locations = {}
    for path in sorted(folder.glob("top.ser.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] == 24 and sym.name.startswith("anon."):
                require(sym["st_value"] == 0, "location base")
                locations[sym.name] = elf, elf.get_section(sym["st_shndx"])
    for f in (edge for va in ROOTS for edge in rows[va]["fields"]):
        if f["kind"] != 2:
            continue
        a = int(f["dest"], 16)
        elf, loc = locations[f["symbol"]]
        require(loc.data() == node.read(a, 24, ".data.rel.ro") ==
                struct.pack("<QQII", 0, 95, *margin["LOCS"][a]), "source location")
        (off, kind, _, add, sym), = relocs(elf, loc.name)
        require((off, kind, add, sym["st_value"]) == (0, 1, 0, 0), "path field")
        path = elf.get_section(sym["st_shndx"]).data()[:95]
        require(path == node.read(0x43A956, 95, ".rodata") and path.endswith(b"btree/navigate.rs"), "path")
        pool[hex(a)] = [loc.data().hex(), path.decode()]
    literals = {0x6442C7: b"usdcSupply", 0x6442D1: b"effectiveRate", 0x458F38: b"interest",
                0x6442DE: b"active", 0x6440F5: b"}", 0x43B857: b"\xc0\0",
                0x6408E9: b"there should be an error"}
    for va in (DATE, VALUE):
        elf, sec = obj[rows[va]["symbol"]]
        for (_, kind, _, _, sym), (_, _, dest) in zip(relocs(elf, sec.name), PLAN[va][2], strict=True):
            if kind != 2 or dest in (FMT, VT[2]):
                continue
            section = elf.get_section(sym["st_shndx"])
            raw = section.data()[sym["st_value"]:]
            if dest in literals:
                expected = literals[dest]
                require(raw[:len(expected)] == expected == node.read(dest, len(expected), ".rodata"), "literal")
                pool[hex(dest)] = expected.hex()
            else:
                target = node.read(dest, 24, ".data.rel.ro")
                require(dest == 0x6460BD8 and raw[:8] == target[:8] == bytes(8)
                        and raw[16:24] == target[16:], "panic coordinates")
                pool[hex(dest)] = dict(target=target.hex(), source=raw[:24].hex(), paths_compared=False)
    return dict(slots=slots, pool=pool, runtime=base["bindings"](node))


def trace(node):
    selector, table, slot, arm = 0x2F00C30, 0x642598, 53, 0x2F00D1E
    dispatch = {i.address: i for i in node.instructions(selector)}
    ref = dispatch[selector + 0x22]
    require(ref.mnemonic == "lea" and ref.address + ref.size + ref.disp == table, "table address")
    delta, = struct.unpack("<i", node.read(table + 4 * slot, 4, ".rodata"))
    require(table + delta == arm and dispatch[arm].op_str == "r14, 8", "arm")
    calls = arrays["incoming"](node, arm + 10, 0x2EFBAD0, 0x2EFBE09, SEQ)
    ins = {i.address - SEQ: i for i in node.instructions(SEQ)}
    require(ins[0xAE].disp == 40 and ins[0xB3].disp == 8, "ring step and value")
    require(all(ins[i].operands[1].mem.scale == 4 for i in [0x340, 0x4C0, 0x7AF]), "key scale")
    require(ins[0x7C].mnemonic == "je" and ins[0x7C].op_str == hex(SEQ+0xC7), "empty")
    writes = [0x6E, 0xD8, 0x4F2, 0x517, 0x562, 0x59B, 0x7F0, 0x813, 0x861, 0x93F]
    chars = "[],[,],[,]"
    for pc, char in zip(writes, chars, strict=True):
        i = ins[pc]
        require(i.mnemonic == "mov" and i.op_str.startswith("byte ptr") and
                i.operands[-1].imm == ord(char), "JSON delimiter")
    require(ins[0x57E].mnemonic == "jne" and ins[0x57E].op_str == hex(SEQ+0x94C), "error exit")
    return dict(slot=slot, delta=delta, incoming=calls, instructions=len(ins), stride=40,
                delimiters=dict(zip(writes, chars, strict=True)))
def census(build):
    node = q["Image"](q["NODE"])
    folder = build / "normal"
    obj, plain = arrays["objects"](folder), arrays["objects"](build / "integer")
    helpers = compare(node, obj)
    pool = data(node, folder, obj, helpers)
    rows, gaps, blob = [], {}, bytearray()
    for va in ROOTS:
        row = helpers.pop(va)
        raw = bytes.fromhex(row["raw"])
        require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"], "CFI bytes")
        mask = {f["offset"] + i for f in row["fields"] for i in range(4)}
        require(len(mask) == 4 * len(row["fields"]), "fields overlap")
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                          enumerate(zip(node.code(a), raw, strict=True)))]
        require(matches == [va], "ambiguous sequence writer")
        print(hex(va), "unique of", len(spans), "same-size single-start FDEs")
        entry = "integer"
        gaps[entry] = arrays["mismatch"](node, plain, sequence(plain), va)
        row.update(start=va, end=va+len(raw), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=matches, path=trace(node))
        rows.append(row)
        blob.extend(raw)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", HERE / "build.sh",
             ROOT / "src/node-runtime/Cargo.lock", ROOT / "src/node-runtime/Cargo.toml",
             ROOT / "src/node115-base/vendor/chrono-0.4.38/src/naive/date/mod.rs",
             HERE.parent / "RE-012-info-array-writers-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=rows, gaps=gaps, helpers=helpers, constants=pool,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "wire, CFI, LSDA and corruption controls passed")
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
                            dependency="vendored-crates", source_kind="serde_core collect_seq with serde_json",
                            boundary_basis="Full #115 FDE, JSON array call path, rustc 1.95.0 symbol, CFI and LSDA",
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
