"""RE-012 #3921. Compare the three annotation pair writers and shared callees on #115."""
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
WINDOW_PREFIX = "node115-info-annotation-arrays-"
CAT, TOKEN, COIN = 0x2EB5140, 0x2EB8340, 0x2EB9BE0
ROOTS = {CAT: "perpCategories JSON pairs, stride 48",
         TOKEN: "tokenConciseAnnotations JSON pairs, stride 80",
         COIN: "perpConciseAnnotations JSON pairs, stride 96"}
# Rust entry, selector slot and target, response wrapper, ring stride site,
# length-zero branch and target, bracket and comma writes in pair order.
PATHS = {
    CAT: ("categories", 44, 0x2F00E2D, 0x2EF9940, 0xB3, 48, 0x7F, 0xC6,
          (0x71, 0xD7, 0x38C, 0x3F0, 0x453, 0x6A2, 0x6BF, 0x728, 0x883)),
    TOKEN: ("token", 47, 0x2F00D3A, 0x2EFF060, 0xB0, 80, 0x7E, 0xC7,
            (0x70, 0xD8, 0x52A, 0x559, 0x59B, 0x7EA, 0x809, 0x838, 0x909)),
    COIN: ("brief", 45, 0x2F0135C, 0x2EFD200, 0xAF, 96, 0x7D, 0xC6,
           (0x6F, 0xD7, 0x531, 0x59F, 0x5DB, 0x831, 0x9E0)),
}
ESCAPE = amount["ESCAPE"]
TEXT = ("27format_escaped_str_contents", 4, ESCAPE)
NUM = ("13serialize_u64", 4, 0x2EE1EE0)
BRIEF = ("ser..Brief", 4, 0x2F05440)
PANIC = margin["PANIC"]
FAIL = [("anon.", 2, 0x640901), ("anon.", 2, 0x6460C08), ("panicking5panic", 9, 0x64DF730)]
DIGITS = (".rodata.", 2, 0x642459)
ITOA = (".data.rel.ro.", 2, 0x6461390)
PLAN = {
    CAT: (2998, "collect_seq17", [TEXT] * 3 + [GROW] * 16 + PANIC[:2] + [GROW]
          + PANIC[2:] + PANIC[:2] * 2),
    TOKEN: (2693, "collect_seq17", [NUM, BRIEF, NUM] + [GROW] * 10 + PANIC[:2] * 3 + PANIC[2:]),
    COIN: (2994, "collect_seq17", [TEXT, BRIEF, TEXT] + [GROW] * 14 + PANIC[:2] * 3 + PANIC[2:]),
    NUM[2]: (434, NUM[0], [DIGITS] * 3 + [margin["COPY"], GROW, ITOA,
                           ("panic_const_sub_overflow", 9, 0x64DF848), ITOA,
                           ("panic_const_add_overflow", 9, 0x64DF520)]),
    BRIEF[2]: (360, BRIEF[0], [
        ("anon.", 2, 0x459690), ("serialize_entry", 4, 0x2EBC990),
        ("anon.", 2, 0x64337F), ("serialize_entry", 4, 0x2EBB1B0),
        ("anon.", 2, 0x459368), ("serialize_entry", 4, 0x2EC2F40),
        ("6syntax", 9, 0x64E0B08), GROW, GROW]),
    0x2EBC990: (547, "serialize_entry", [TEXT, TEXT] + FAIL + [GROW] * 6),
    0x2EBB1B0: (609, "serialize_entry", [TEXT, TEXT] + FAIL + [GROW] * 7),
    **{a: amount["PLAN"][a] for a in (ESCAPE, GROW[2], 0x2EF3680)},
}


def sequence(obj, entry):
    elf, sec = obj[entry]
    (_, k, name, add, _), = relocs(elf, sec.name)
    require((k, add) == (4, -4) and "collect_seq17" in name, "adapter")
    return name


def compare(node, obj):
    names = {a: sequence(obj, path[0]) for a, path in PATHS.items()}
    rows = {}
    for va, probe in PLAN.items():
        name = names[va]
        require(probe[1] in name, "callee")
        row = base["compare"](node, *obj[name], va, probe)
        row["symbol"] = name
        rows[va] = row
        for f in row["fields"]:
            dest = int(f["dest"], 16)
            if dest in PLAN:
                require(names.setdefault(dest, f["symbol"]) == f["symbol"], "split helper")
    return rows


def data(node, folder, obj, rows):
    slots = {0x64E13D8: 0x946DCC, 0x64E13E0: 0x946ECC, 0x64DF830: 0x1680C10,
             0x64DF848: 0x1681E40, 0x64DF520: 0x1681DA0, 0x64E0B08: 0x5C54800,
             0x6461390: 0x43EB44, 0x6460C08: 0x449AD3, 0x64DF730: 0x1680E60,
             **dict.fromkeys(margin["LOCS"], 0x43A956)}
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
    literals = {0x459690: b"category", 0x64337F: b"displayName", 0x459368: b"keywords",
                0x640901: b"internal error: entered unreachable code",
                0x642459: b"".join(f"{n:02}".encode() for n in range(100))}
    for va in (NUM[2], BRIEF[2], 0x2EBC990, 0x2EBB1B0):
        elf, sec = obj[rows[va]["symbol"]]
        for (_, kind, _, _, sym), (_, _, dest) in zip(relocs(elf, sec.name), PLAN[va][2], strict=True):
            if kind != 2:
                continue
            data = elf.get_section(sym["st_shndx"])
            start = sym["st_value"]
            if dest in literals:
                expected = literals[dest]
                size = sym["st_size"] or len(data.data())
                require(data.data()[start:start+size] == expected ==
                        node.read(dest, size, ".rodata"), "literal")
                pool[hex(dest)] = expected.decode()
                continue
            # Vendor paths differ. Retain the mismatch and compare line/column only.
            target = node.read(dest, 24, ".data.rel.ro")
            raw = data.data()[start:start+24]
            require(raw[:8] == target[:8] == bytes(8) and raw[16:] == target[16:], "panic coordinates")
            pool[hex(dest)] = dict(target=target.hex(), source=raw.hex(), paths_compared=False)
    return dict(slots=slots, pool=pool, runtime=base["bindings"](node))


def trace(node, va):
    entry, slot, arm, wrapper, site, stride, branch, empty, writes = PATHS[va]
    selector, table = 0x2F00C30, 0x642598
    dispatch = {i.address: i for i in node.instructions(selector)}
    ref = dispatch[selector + 0x22]
    require(ref.mnemonic == "lea" and ref.address + ref.size + ref.disp == table, "table address")
    delta, = struct.unpack("<i", node.read(table + 4 * slot, 4, ".rodata"))
    require(table + delta == arm and dispatch[arm].op_str == "r14, 8", "arm")
    calls = arrays["incoming"](node, arm + 10, wrapper, wrapper + 0x121, va)
    ins = {i.address - va: i for i in node.instructions(va)}
    require(ins[site].mnemonic == "lea" and ins[site].disp == stride, "ring step")
    require(ins[branch].mnemonic == "je" and ins[branch].op_str == hex(va + empty), "empty")
    chars = "[][,],]" if va == COIN else "[][,],[,]"
    for pc, char in zip(writes, chars, strict=True):
        i = ins[pc]
        require(i.mnemonic == "mov" and i.op_str.startswith("byte ptr") and
                i.operands[-1].imm == ord(char), "JSON delimiter")
    if va != CAT:
        pc, end = (0x57E, 0x916) if va == TOKEN else (0x5BE, 0x9ED)
        require(ins[pc].mnemonic == "jne" and ins[pc].op_str == hex(va + end)
                and ins[end].mnemonic == "add", "row error exit")
    return dict(entry=entry, slot=slot, delta=delta, incoming=calls, instructions=len(ins),
                stride=stride, delimiters=dict(zip(writes, chars, strict=True)))


def census(build):
    node = q["Image"](q["NODE"])
    folder = build / "normal"
    obj, plain = arrays["objects"](folder), arrays["objects"](build / "plain")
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
        entry = PATHS[va][0]
        gaps[entry] = arrays["mismatch"](node, plain, sequence(plain, entry), va)
        row.update(start=va, end=va+len(raw), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=matches, path=trace(node, va))
        rows.append(row)
        blob.extend(raw)
    key = helpers[BRIEF[2]]["fields"][5]["symbol"]
    gaps["keywords"] = arrays["mismatch"](node, obj, key, 0x2EC2F40)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", HERE / "build.sh",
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
