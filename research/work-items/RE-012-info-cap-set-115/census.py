"""RE-012 #3921. Compare the open interest cap set writer and shared callees on #115."""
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
WINDOW_PREFIX = "node115-info-cap-set-"
CAP = 0x2EB07A0
ROOTS = {CAP: "perpsAtOpenInterestCap JSON set of coin names"}
ESCAPE = amount["ESCAPE"]
PANIC = margin["PANIC"]
PLAN = {
    CAP: (1176, "collect_seq17", [("27format_escaped_str_contents", 4, ESCAPE)] +
          [GROW] * 5 + PANIC[:2] + PANIC),
    **{a: amount["PLAN"][a] for a in (ESCAPE, GROW[2], 0x2EF3680)},
}


def sequence(obj, entry):
    elf, sec = obj[entry]
    (_, k, name, add, _), = relocs(elf, sec.name)
    require((k, add) == (4, -4) and "collect_seq17" in name, "adapter")
    return name


def compare(node, obj):
    names = {CAP: sequence(obj, "set")}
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
    return dict(slots=slots, pool=pool, runtime=base["bindings"](node))


def trace(node, va):
    slot, arm = 32, 0x2F01340
    selector, table = 0x2F00C30, 0x642598
    dispatch = {i.address: i for i in node.instructions(selector)}
    ref = dispatch[selector + 0x22]
    require(ref.mnemonic == "lea" and ref.address + ref.size + ref.disp == table, "table address")
    delta, = struct.unpack("<i", node.read(table + 4 * slot, 4, ".rodata"))
    require(table + delta == arm and dispatch[arm].op_str == "r14, 8", "arm")
    calls = arrays["incoming"](node, arm + 10, 0x2EF4640, 0x2EF4691, va)
    tail = next(i for i in node.instructions(0x2EC6DF0) if i.address == 0x2EC6EAA)
    require(tail.mnemonic == "jmp" and tail.op_str == hex(va), "second user")
    calls[hex(tail.address)] = dict(fde=node.frame(0x2EC6DF0), dest=hex(va), raw=tail.bytes.hex())
    ins = {i.address - va: i for i in node.instructions(va)}
    sites = {}
    for pc, op, arg in [
        (0x16, "mov", "r15, qword ptr [rsi + 0x10]"), (0x40, "je", hex(va+0x345)),
        (0x70, "mov", "r12, qword ptr [r12 + 0x118]"),
        (0x103, "movzx", "ecx, word ptr [r12 + 0x110]"),
        (0x113, "cmp", "cx, word ptr [rax + 0x112]"),
        (0x130, "lea", "rcx, [rcx + rcx*2]"),
        (0x134, "mov", "r14, qword ptr [rax + rcx*8 + 0x10]"),
        (0x139, "mov", "rdx, qword ptr [rax + rcx*8 + 0x18]"),
        (0x165, "call", hex(ESCAPE)),
    ]:
        i = ins[pc]
        require((i.mnemonic, i.op_str) == (op, arg), "tree step")
        sites[hex(i.address)] = [i.bytes.hex(), op, arg]
    writes = [0x32, 0x154, 0x17B, 0x2A5, 0x352]
    chars = '["",]'
    for pc, char in zip(writes, chars, strict=True):
        i = ins[pc]
        require(i.mnemonic == "mov" and i.op_str.startswith("byte ptr") and
                i.operands[-1].imm == ord(char), "JSON delimiter")
    return dict(slot=slot, delta=delta, incoming=calls, instructions=len(ins),
                sites=sites, delimiters=dict(zip(writes, chars, strict=True)))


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
        entry = "set"
        gaps[entry] = arrays["mismatch"](node, plain, sequence(plain, entry), va)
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
