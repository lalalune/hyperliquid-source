"""Rebuild three Result destructors from SpotClearinghouse dispatch."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ema", "research/work-items/RE-007-risk-oracle-ema/verify.py")
ema = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ema)
elf, need = ema.elf, ema.need
USER, OUTCOME, QUESTION, IO = 0x30138b0, 0x301ffc0, 0x30205c0, 0x3025e80
LABEL = {USER: "SpotUserState", OUTCOME: "SettledOutcomeSpec", QUESTION: "SettledQuestionSpec"}
ROOT = 0x31b5450
SITES = [0x795, 0x93f, 0x951, 0x96f]
ROUTES = {
    USER: [(ROOT, [0x78c, 0xe8f]), (0x31541c0, SITES)],
    OUTCOME: [(ROOT, [0xf9b]), (0x3089400, [0x1db, 0x38f]), (0x3339990, SITES)],
    QUESTION: [(ROOT, [0xf9b]), (0x3089400, [0xe21, 0x16ce]), (0x31ef750, SITES)],
}
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
CHECK = [FREE, 0x647a820, 0x647a910, 0x64df520]
ema.EXPECTED = {
    USER: [0x657678, IO, FREE, 0x3d82250, *CHECK, 0x3008ab0, PANIC,
           0x3d82250, FREE, RESUME, PANIC],
    OUTCOME: [0x6588d8, IO, FREE, 0x3da62a0, *CHECK, FREE, RESUME, 0x301bd10, RESUME, PANIC],
    QUESTION: [0x65892c, IO, FREE, 0x3da7ba0, *CHECK, FREE, RESUME, 0x301c380, RESUME, PANIC],
    IO: [FREE]*4 + [RESUME],
}
RAW = b"/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs"
LOC = {0x647a820: struct.pack("<QQII", 0, len(RAW), 2489, 9),
       0x647a910: struct.pack("<QQII", 0, len(RAW), 169, 43)}
ema.INNER = {va: (0, 0x43b901, RAW) for va in LOC}
ema.DATA = {**LOC, **{ema.EXPECTED[v][0]: bytes(28) for v in ROUTES}}


def table(t, path, sym, va, base):
    obj = ema.ELFFile(ema.io.BytesIO(path.read_bytes()))
    tab = obj.get_section_by_name(".symtab")
    sec = obj.get_section_by_name(".rodata." + sym)
    need(sec.data() == bytes(28), "table bytes")
    text = obj.get_section_index(".text." + sym)
    rel = obj.get_section_by_name(".rela" + sec.name)
    offsets = []
    for i, row in zip(range(0, 28, 4), rel.iter_relocations(), strict=True):
        symbol = tab.get_symbol(row["r_info_sym"])
        need((row["r_offset"], row["r_info_type"], symbol["st_shndx"]) == (i, 2, text), "PC32")
        offsets.append(symbol["st_value"] + row["r_addend"] - i)
    raw = elf.rodata(t, base, 28)
    need(struct.pack("<7i", *(va+x-base for x in offsets)) == raw, "jump table")
    a, b, c = (0x3f, 0x108, 0xe5) if va == USER else (0x3c, 0xc5, 0xab)
    need(offsets == [a, a, b, b, b, c, c], "error paths")
    for j in range(7):
        changed = offsets.copy()
        changed[j] += 1
        need(struct.pack("<7i", *(va+x-base for x in changed)) != raw, "table redirect")
    print("jump table", hex(base), raw.hex(), *map(hex, offsets))


def children(t, node, units, path, rows, targets):
    seen = set()
    for r, dest in zip(rows, targets, strict=True):
        if r["kind"] != 4 or dest in seen or dest == RESUME:
            continue
        seen.add(dest)
        name = ema.name(r)
        code, rel, owner = ema.pick(units, name, path)
        raw = t.read(dest, t.fde_extent(dest))
        same = len(code) == len(raw) and not elf.bp.compare(code, raw, elf.strip(rel))[
            "non_relocation_difference_offsets"]
        print("child", hex(dest), len(code), len(raw), elf.sha(code), elf.sha(raw), same)
        if dest == IO:
            need("std..io..error..Error" in name and same and
                 ema.place(code, rel, dest, ema.EXPECTED[IO]) == raw, "I/O drop")
            print("IO source", code.hex())
            print("IO target", raw.hex())
            ema.unwind(node, owner, name, dest)


def compare(t, node, ptr, units, va):
    sym, code, rows, path, raw, stats = ema.trace(t, units, ROUTES[va]+[(va, [])])
    need("drop_in_place" in sym and "result..Result" in sym and
         "exch..SeqMap" in sym and LABEL[va] in sym, "specialization")
    print(hex(va), len(code), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "fields", len(rows))
    print("source", code.hex())
    print("target", raw.hex())
    ema.unwind(node, path, sym, va)
    ema.controls(t, code, rows, va, raw)
    pins = ema.EXPECTED[va]
    need(rows[0]["symbol"] == ".rodata."+sym, "table symbol")
    table(t, path, sym, va, pins[0])
    saved = ema.DATA
    try:
        ema.DATA = LOC
        ema.check_data(t, ptr, path, sym, rows, pins)
    finally:
        ema.DATA = saved
    children(t, node, units, path, rows, pins)
    for r, dest in zip(rows, pins, strict=True):
        r["resolved"] = hex(dest)
        print("RELA", hex(va+r["offset"]), r["kind"], r["addend"], hex(dest))
    return code, dict(start=va, end=va+len(raw), target="node115", sha256=elf.TARGET_SHA256,
                      symbol=sym, relocations=rows, source_body_sha256=elf.sha(code),
                      target_body_sha256=elf.sha(raw), **stats)


def main(root, write):
    t, node = elf.Target(), ema.uw.load_target()
    print("node #115", elf.TARGET_SHA256, "pyelftools", ema.elftools.__version__)
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in ema.GOT.items():
        need(ptr[slot] == dest, "GOT")
        print("GOT", hex(slot), hex(dest))
    need(elf.rodata(t, RESUME, 6) == bytes.fromhex("ff2522d70f00"), "unwind stub")
    with elf.TARGET.open("rb") as f:
        obj = ema.ELFFile(f)
        slot, = [r for r in obj.get_section_by_name(".rela.plt").iter_relocations()
                 if r["r_offset"] == 0x64ee178]
        need(slot["r_info_type"] == 7 and obj.get_section_by_name(".dynsym").get_symbol(
            slot["r_info_sym"]).name == "_Unwind_Resume", "unwind slot")
    records, bodies = [], bytearray()
    builds = [ema.definitions(root / v) for v in "ab"]
    direct = ema.definitions(root/"direct")
    for va in ROUTES:
        first, second = [compare(t, node, ptr, units, va) for units in builds]
        need(first == second, "repeat")
        code, row = first
        row["source_offset"] = len(bodies)
        bodies.extend(code)
        records.append(row)
        (miss, rel, path), = [c for s, copies in direct.items() if "result..Result" in s
                              and "exch..SeqMap" in s and LABEL[va] in s and "drop_in_place" in s
                              for c in copies]
        i = 0x3f if va == USER else 0x3c
        need(len(miss) == len(code)-(0 if va == USER else 3) and
             miss[i:i+4] == bytes.fromhex("488b7f10" if va == USER else "488b7b10"), "control")
        if va == USER:
            need([j for j, pair in enumerate(zip(miss, code)) if pair[0] != pair[1]] == [64, 65],
                 "I/O pointer vs value")
        print("direct", hex(va), len(miss), miss.hex())
    left, right = bodies[392:680], bodies[680:]
    need([(i, x, y) for i, (x, y) in enumerate(zip(left, right, strict=True)) if x != y] ==
         [(0xa4, 6, 5), (0xf2, 6, 5)], "shift difference")
    data, info = HERE/"bodies.bin", HERE/"records.json"
    if write:
        data.write_bytes(bodies)
        info.write_text(json.dumps({"records": records}, indent=2, sort_keys=True)+"\n")
    need(data.read_bytes() == bodies and ema.stable(json.loads(info.read_bytes())["records"]) ==
         ema.stable(records), "archive")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
