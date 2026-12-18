"""RE-012 #3921. Compare the two nullable pair writers and shared callees on #115."""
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
WINDOW_PREFIX = "node115-info-nullable-market-flags-"
MARKETS, FLAGS = 0x2EB1F00, 0x2EB5D00
ROOTS = {MARKETS: "allBorrowLendReserveStates nullable pairs, stride 104",
         FLAGS: "userStarState dexToState nullable pairs, stride 32"}
# Entry, selector slot and arm, wrapper, ring stride site, stride,
# empty branch and exit, first and subsequent tag tests, null block and store.
PATHS = {
    MARKETS: ("markets", 41, 0x2F01138, 0x2EF94C0, 0xB1, 104, 0x7F, 0xC8,
              (0x55F, 0x959), 0x681, 0x69C),
    FLAGS: ("flags", 54, 0x2F014E2, 0x2F00880, 0xA0, 32, 0x6E, 0xB7,
            (0x3F6, 0xA26), 0x728, 0x73C),
}
ESCAPE = amount["ESCAPE"]
TEXT = ("27format_escaped_str_contents", 4, ESCAPE)
NUM = ("13serialize_u64", 4, 0x2EE1EE0)
RESERVE = ("ser..Market", 4, 0x2F0FA60)
STATE = ("ser..Flags", 4, 0x2F181C0)
SYNTAX = ("6syntax", 9, 0x64E0B08)
BOOL = ("serialize_entry", 4, 0x2EBC090)
AMOUNT = ("serialize_entry", 4, 0x2EBFD30)
OPTION = ("serialize_entry", 4, 0x2EC4170)
FIELDS = [
    (0x4516E0, b"borrowYearlyRate", AMOUNT), (0x452B20, b"supplyYearlyRate", AMOUNT),
    (0x643E18, b"balance", AMOUNT), (0x643E1F, b"utilization", OPTION),
    (0x459BE8, b"oraclePx", OPTION), (0x643D9F, b"ltv", AMOUNT),
    (0x643E2A, b"totalSupplied", OPTION), (0x643E37, b"totalBorrowed", OPTION),
]
PANIC = margin["PANIC"]
FAIL = [("anon.", 2, 0x640901), ("anon.", 2, 0x6460C08), ("panicking5panic", 9, 0x64DF730)]
DIGITS = (".rodata.", 2, 0x642459)
ITOA = (".data.rel.ro.", 2, 0x6461390)
PLAN = {
    MARKETS: (2728, "collect_seq17", [NUM] + [GROW] * 5 + PANIC[:2] * 2
              + [RESERVE, NUM] + [GROW] * 6 + PANIC),
    FLAGS: (3062, "collect_seq17", [TEXT] + [GROW] * 7 + PANIC[:2] * 2
            + [STATE, TEXT] + [GROW] * 8 + PANIC),
    RESERVE[2]: (519, RESERVE[0], [edge for addr, _, ref in FIELDS for edge in
                 (("anon.", 2, addr), ref)] + [("anon.", 2, 0x643D94),
                 ("extend_from_slice", 4, 0x2EE9E50), SYNTAX, GROW]),
    STATE[2]: (283, STATE[0], [("anon.", 2, 0x644536), BOOL,
               ("anon.", 2, 0x644542), BOOL, SYNTAX, GROW, GROW]),
    0x2EE9E50: (106, "extend_from_slice", [margin["COPY"], GROW]),
    NUM[2]: (434, NUM[0], [DIGITS] * 3 + [margin["COPY"], GROW, ITOA,
                           ("panic_const_sub_overflow", 9, 0x64DF848), ITOA,
                           ("panic_const_add_overflow", 9, 0x64DF520)]),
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
    literals = {**{a: text for a, text, _ in FIELDS}, 0x643D94: b"}",
                0x644536: b"isReduceOnly", 0x644542: b"isBackstopLiquidatorDepositAllowed",
                0x640901: b"internal error: entered unreachable code",
                0x642459: b"".join(f"{n:02}".encode() for n in range(100))}
    for va in (NUM[2], RESERVE[2], STATE[2]):
        elf, sec = obj[rows[va]["symbol"]]
        for (_, kind, _, _, sym), (_, _, dest) in zip(relocs(elf, sec.name), PLAN[va][2], strict=True):
            if kind != 2:
                continue
            data = elf.get_section(sym["st_shndx"])
            start = sym["st_value"]
            if dest in literals:
                expected = literals[dest]
                size = len(expected)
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
    entry, slot, arm, wrapper, site, stride, branch, empty, tests, absent, store = PATHS[va]
    selector, table = 0x2F00C30, 0x642598
    dispatch = {i.address: i for i in node.instructions(selector)}
    ref = dispatch[selector + 0x22]
    require(ref.mnemonic == "lea" and ref.address + ref.size + ref.disp == table, "table address")
    delta, = struct.unpack("<i", node.read(table + 4 * slot, 4, ".rodata"))
    require(table + delta == arm and dispatch[arm].op_str == ("r14, 8" if va == MARKETS else "r15, [r14 + 8]"), "arm")
    if va == MARKETS:
        calls = arrays["incoming"](node, arm + 10, wrapper, 0x2EF95D5, va)
    else:
        calls = arrays["incoming"](node, arm + 29, wrapper, 0x2F008D1, 0x2F180E0)
        for start, offset, dest in [(0x2F180E0, 0x41, 0x2EC7990), (0x2EC7990, 0x162, FLAGS)]:
            body = {i.address-start: i for i in node.instructions(start)}
            i = body[offset]
            require(i.mnemonic == "call" and i.op_str == hex(dest), "dex path")
            calls[hex(i.address)] = dict(fde=node.frame(start), dest=hex(dest), raw=i.bytes.hex())
            if start == 0x2F180E0:
                key = body[0x32]
                require(key.address + key.size + key.disp == 0x64452C and
                        node.read(0x64452C, 10, ".rodata") == b"dexToState", "map label")
    ins = {i.address - va: i for i in node.instructions(va)}
    require(ins[site].mnemonic == "lea" and ins[site].disp == stride, "ring step")
    require(ins[branch].mnemonic == "je" and ins[branch].op_str == hex(va + empty), "empty")
    width = 4 if va == MARKETS else 1
    for pc in tests:
        i = ins[pc]
        require(i.mnemonic == "cmp" and i.operands[0].size == width and
                i.operands[1].imm == 2, "absent tag")
        j = ins[pc+i.size]
        require(j.mnemonic == "je" and j.op_str == hex(va+absent), "absent branch")
    i = ins[store]
    require(i.mnemonic == "mov" and i.operands[0].size == 4 and
            struct.pack("<I", i.operands[1].imm) == b"null", "null output")
    controls = {pc: [ins[pc].bytes.hex(), ins[pc].mnemonic, ins[pc].op_str]
                for pc in (*tests, absent, store)}
    return dict(entry=entry, slot=slot, delta=delta, incoming=calls, instructions=len(ins),
                stride=stride, null_sites=controls, width=width)


def census(build):
    node = q["Image"](q["NODE"])
    folder = build / "normal"
    obj, required = arrays["objects"](folder), arrays["objects"](build / "required")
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
        gaps[entry] = arrays["mismatch"](node, required, sequence(required, entry), va)
        row.update(start=va, end=va+len(raw), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=matches, path=trace(node, va))
        rows.append(row)
        blob.extend(raw)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-array-writers-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=rows, gaps=gaps, helpers=helpers, constants=pool,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "wire, CFI, LSDA and corruption controls passed")
    return (json.dumps(doc, indent=2) + "\n").encode(), bytes(blob)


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
