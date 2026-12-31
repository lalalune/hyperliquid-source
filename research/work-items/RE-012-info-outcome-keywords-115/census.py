"""RE-012 #3921. Validate the outcomeTemplates keyword array and its enum writer on #115."""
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
projection = runpy.run_path(str(HERE.parent / "RE-012-info-outcome-projection-115/census.py"))
margin, base, q, relocs, sha, require, GROW = (
    arrays[k] for k in ("margin", "base", "q", "relocs", "sha", "require", "GROW"))
WINDOW_PREFIX = "node115-info-outcome-keywords-"
WRITE, HINT, TABLE = 0x2EB6A40, 0x2EE2CE0, 0x642320
ROOTS = {WRITE: "outcomeTemplates keywords JSON array of string and hint pairs"}
ESCAPE = amount["ESCAPE"]
TEXT = ("27format_escaped_str_contents", 4, ESCAPE)
PANIC = margin["PANIC"]
LABELS = {0x458FD8: "dateTime", 0x6423DB: "hlPerp", 0x6423CA: "string", 0x6423D0: "shortString",
          0x459F7C: "date", 0x45A0D4: "uInt", 0x458CE8: "uDecimal"}
PLAN = {
    WRITE: (3008, "collect_seq17", [TEXT, ("ser..Hint", 4, HINT), TEXT] + [GROW] * 14
            + PANIC[:2] * 3 + PANIC[2:]),
    HINT: (637, "ser..Hint", [(".rodata.", 2, TABLE)] + [("anon.", 2, a) for a in LABELS]
           + [TEXT] + [GROW] * 8),
    **{a: amount["PLAN"][a] for a in (ESCAPE, GROW[2], 0x2EF3680)},
}


def compare(node, obj):
    entry, = [n for n in obj if "collect_seq17" in n]
    names = {WRITE: entry}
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
    for f in rows[WRITE]["fields"]:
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

    elf, sec = obj[rows[HINT]["symbol"]]
    jump, *strings = [r[4] for r in relocs(elf, sec.name) if r[1] == 2]
    for sym, (a, text) in zip(strings, LABELS.items(), strict=True):
        start, size = sym["st_value"], sym["st_size"]
        raw = elf.get_section(sym["st_shndx"]).data()[start:start + size]
        require(raw == text.encode() == node.read(a, size, ".rodata"), "hint label")
        pool[hex(a)] = text
    table = elf.get_section(jump["st_shndx"])
    require(jump["st_value"] == 0 and table.data() == bytes(28), "enum placeholders")
    entries = []
    for index, (off, k, label, add, sym) in enumerate(relocs(elf, table.name)):
        require((off, k, label, sym["st_value"]) == (4 * index, 2, sec.name, 0), "enum relocation")
        entries.append(HINT + add - TABLE - off)
    require(struct.pack("<7i", *entries) == node.read(TABLE, 28, ".rodata"), "enum targets")
    return dict(slots=slots, pool=pool, hint_offsets=entries, runtime=base["bindings"](node))


def boundaries(node):
    ins = {i.address - WRITE: i for i in node.instructions(WRITE)}
    for pc, op, operand in [
        (0x28, "cmp", "rbx, 2"), (0x34, "shr", "rax, 5"), (0x3E, "shr", "rbp, 5"),
        (0x5E, "mov", "byte ptr [rax + rsi], 0x5b"), (0x69, "test", "rbp, rbp"),
        (0x6C, "je", hex(WRITE + 0xBA)), (0xD0, "mov", "byte ptr [rcx + rsi], 0x5d"),
        (0x9E, "lea", "rbp, [r15 + 0x20]"), (0xA2, "lea", "rax, [r15 + 0x18]"),
        (0x370, "lea", "rax, [rax + r12 + 0x114]"), (0x3AD, "mov", "byte ptr [rax + rsi], 0x5b"),
        (0x409, "mov", "byte ptr [rax + rsi], 0x2c"), (0x426, "call", hex(HINT)),
        (0x42B, "test", "rax, rax"), (0x42E, "jne", hex(WRITE + 0x872)),
        (0x450, "mov", "byte ptr [rax + rsi], 0x5d"), (0x46B, "je", hex(WRITE + 0x851)),
        (0x66C, "lea", "r14, [rax + r12 + 0x114]"), (0x6A0, "mov", "byte ptr [rcx + rax], 0x2c"),
        (0x726, "jmp", hex(WRITE + 0x420)), (0x865, "mov", "byte ptr [rax + rsi], 0x5d"),
        (0x870, "xor", "eax, eax"), (0x872, "add", "rsp, 0x28"),
    ]:
        require((ins[pc].mnemonic, ins[pc].op_str) == (op, operand), hex(pc))
    return len(ins)


def census(build):
    node = q["Image"](q["NODE"])
    folder = build / "normal"
    obj = arrays["objects"](folder)
    rows = compare(node, obj)
    pool = data(node, folder, obj, rows)
    row = rows.pop(WRITE)
    raw = bytes.fromhex(row["raw"])
    require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"], "CFI bytes")
    mask = {f["offset"] + i for f in row["fields"] for i in range(4)}
    require(len(mask) == 100, "fields overlap")
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), raw, strict=True)))]
    require(matches == [WRITE], "ambiguous sequence writer")
    print(hex(WRITE), "unique of", len(spans), "same-size single-start FDEs")
    alt = arrays["objects"](build / "no_hint")
    name, = [n for n in alt if "collect_seq17" in n]
    negative = arrays["mismatch"](node, alt, name, WRITE)
    row.update(start=WRITE, end=WRITE+len(raw), label=ROOTS[WRITE], source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=matches, instructions=boundaries(node))
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-array-writers-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=[row], no_hint=negative, helpers=rows,
               constants=pool, wire=projection["wire"](node),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "wire, CFI, LSDA and corruption controls passed")
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), raw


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
