"""RE-007 #3916. Two Oracle byte visitors reached through different dispatchers."""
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

KEY, VEC = 0x18779f0, 0x2684b60
ROUTES = {
    KEY: (0x1bcc7d0, 2509, 0x1bccc07, 32),
    VEC: (0x19bc3a0, 2032, 0x19bc85e, 8),
}
SITES = {
    KEY: [0x641f8c0, 0x641ce90, 0x17fbb40, 0x24060a0, 0x641f8c0, 0x641ce90,
          0x17fbb40, 0x642cc18, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120, 0x642e2b8, 0x64df520],
    VEC: [0x64df480, 0x642cbd8, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120, 0x64df4a0,
          0x64df498, 0x642e2b8, 0x64df520, 0x64df4a0, 0x63f0a50],
}
DESC = b"tuple variant ReferenceOracleKey::Perp with 2 elements"
LABELS = {0x642cc18: (0x22f5b60, 0x7bd35d, b"enum OracleKind"),
          0x642cbd8: (0x22f5ae0, 0x5ead08, b"tuple struct OracleKindMap")}
# Supply this pair's bindings to the shared S+A-P, corruption and data checks.
ema.EXPECTED = SITES
ema.GOT = {0x64df6e8: 0x141e3a0, 0x64df508: None, 0x64dfed0: 0x5c4f380, 0x64df520: 0x1681da0, 0x64df480: 0x6355830,
           0x64df4a0: 0x635de30, 0x64df498: 0x141e264}
ema.DATA = {0x641f8c0: struct.pack("<QQ", 0, len(DESC)), 0x641ce90: struct.pack("<4Q", 0, 16, 8, 0),
            0x642e2b8: struct.pack("<QQII", 0, 64, 1096, 17)}
ema.INNER = {0x641f8c0: (0, 0x5cd033, DESC), 0x642e2b8: (0, 0x4366e1, ema.VALUE),
             0x641ce90: (24, 0x5c4f180, None)}


def caller(t, va):
    start, n, site, offset = ROUTES[va]
    need(t.fde_extent(start) == n and start <= site and site+32 <= start+n, "caller boundary")
    raw = t.read(site, 32)
    setup = (b"\x48\x89\x44\x24" + bytes([offset]) + b"\x4c\x89\x4c\x24" + bytes([offset+8])
             + b"\x48\xc7\x44\x24" + bytes([offset+16]) + bytes(4)
             + b"\x48\x8d\x74\x24" + bytes([offset]) + b"\x48\x89\xfb\xe8")
    need(raw == setup + struct.pack("<i", va-site-32), "cursor or call")
    print("caller", hex(start), n, elf.sha(t.read(start, n)), hex(site), raw.hex(), hex(va))


def definition(directory, sym, origin):
    hits = []
    for path in directory.glob("probe.*rcgu.o"):
        buf = path.read_bytes()
        if sym.encode() not in buf:
            continue
        obj = ema.ELFFile(ema.io.BytesIO(buf))
        syms = obj.get_section_by_name(".symtab")
        for s in syms.get_symbol_by_name(sym) or []:
            if s["st_shndx"] != "SHN_UNDEF":
                hits.append((path, obj, syms, s))
    (path, obj, syms, s), = [item for item in hits if item[0] == origin] or hits
    start = s["st_value"]
    sec = obj.get_section(s["st_shndx"])
    body = sec.data()[start:start+s["st_size"]]
    return path, obj, syms, body, sec


def check_visitor(t, path, row, dest, units):
    owner, obj, syms, body, sec = definition(path.parent, row["symbol"], path)
    if dest == 0x44f07a:
        need(body == b"\x0einvalid type: \xc0\x0b, expected \xc0\x00" ==
             elf.rodata(t, dest, len(body)), "template")
        print("template", hex(dest), body.hex())
        return
    method, addr, msg = LABELS[dest]
    need(body == elf.rodata(t, dest, 32), "vtable bytes")
    slot, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
    need((slot["r_offset"], slot["r_info_type"], slot["r_addend"]) == (24, 1, 0), "method slot")
    sym = syms.get_symbol(slot["r_info_sym"]).name
    code, rel, f = ema.pick(units, sym, owner)
    r, = rel
    need((r["kind"], r["offset"], r["addend"], code[14:18]) == (2, 14, -4, bytes(4)), "literal")
    need(code[:14]+struct.pack("<i", addr-method-18)+code[18:] == t.read(method, 25), "method")
    need(ema.ELFFile(ema.io.BytesIO(f.read_bytes())).get_section_by_name(r["symbol"]).data() == msg, "name bytes")
    print("method", hex(method), code.hex(), msg)


def check_custom(node, code, rel, raw, units, sym, path):
    va = 0x18be120
    slots = [0x64df6e8, 0x64df480, 0x64df508, 0x64df498]
    placed = bytearray(code)
    for row, slot in zip(rel, slots, strict=True):
        j = row["offset"]
        need((row["kind"], row["addend"], code[j:j+4]) == (9, -4, bytes(4)), "custom GOT")
        struct.pack_into("<i", placed, j, slot-va-j-4)
        print("custom GOT", hex(j), hex(slot))
    need(placed == raw, "custom placement")
    ema.unwind(node, ema.pick(units, sym, path)[2], sym, va)
    print("custom source", code.hex())
    print("custom target", raw.hex())


def retained_control(root, bodies):
    units = ema.definitions(root/"retained")
    for va, code in bodies.items():
        label = "ReferenceOracleKey" if va == KEY else "VecVisitor"
        (b, rows, path), = [c for s, copies in units.items() if label in s and
                            "9visit_seq" in s for c in copies if len(c[0]) == len(code)]
        need(b == code, "retained parent")
        call, = [r for r in rows if "6custom" in ema.name(r)]
        longer, _, _ = ema.pick(units, ema.name(call), path)
        need(len(longer) == 157 and longer[128:131] == bytes.fromhex("4889d8"), "retained return")
        print("retained", hex(va), len(longer), longer.hex())


def compare(t, node, ptr, units, va):
    n = t.fde_extent(va)
    raw = t.read(va, n)
    label = "ReferenceOracleKey" if va == KEY else "VecVisitor"
    sym, = [s for s, copies in units.items() if label in s and "9visit_seq" in s and len(copies[0][0]) == n]
    code, rows, path = ema.pick(units, sym, None)
    result = elf.bp.compare(code, raw, elf.strip(rows))
    need(result["relocation_qualified"], "outside fields")
    print(hex(va), n, "raw", result["raw_equal_bytes"], "outside",
          result["equal_non_relocation_bytes"], "fields", len(rows))
    print("source", code.hex())
    print("target", raw.hex())
    if va == KEY:
        ema.unwind(node, path, sym, va)
    else:
        built, target = ema.frame(path, sym), node.frame(va)
        print("FDE", hex(target["fde"]), "LSDA", hex(target["lsda_va"]))
        for key in ("range", "cie", "cfa", "lsda", "personality", "sites", "filters", "types"):
            x, y = built[key], target[key]
            if key == "cfa":
                need(x == y + bytes(4) and y.endswith(bytes.fromhex("0ec0020000")), "CFA padding")
                print("object-cfa", x.hex())
            else:
                need(x == y, key)
            print(key, y.hex() if isinstance(y, bytes) else y)
    # The formatter address and both visitor tables are PC32 too.
    data = ema.DATA
    try:
        ema.DATA = data.keys() | LABELS.keys() | {0x2d49fb0, 0x44f07a}
        ema.controls(t, code, rows, va, raw)
    finally:
        ema.DATA = data
    ema.check_data(t, ptr, path, sym, rows, SITES[va])
    seen = set()
    for row, dest in zip(rows, SITES[va], strict=True):
        row["resolved"] = hex(dest)
        print("RELA", hex(va+row["offset"]), row["kind"], row["addend"], hex(dest))
        if dest in LABELS or dest == 0x44f07a:
            check_visitor(t, path, row, dest, units)
        if dest in seen or dest not in (0x24060a0, 0x17fbb40, 0x18be120, 0x2d49fb0):
            continue
        seen.add(dest)
        b, rel, _ = ema.pick(units, ema.name(row), path)
        helper = t.read(dest, t.fde_extent(dest))
        if dest == 0x18be120:
            check_custom(node, b, rel, helper, units, ema.name(row), path)
        need(len(b) == len(helper) and not elf.bp.compare(b, helper, elf.strip(rel))[
            "non_relocation_difference_offsets"], "child " + hex(dest))
        print("child", hex(dest), len(b), elf.sha(b), elf.sha(helper))
    return code, dict(start=va, end=va+n, target="node115", sha256=elf.TARGET_SHA256,
                      symbol=sym, relocations=rows, source_body_sha256=elf.sha(code),
                      target_body_sha256=elf.sha(raw), **result)


def branches(t):
    # Target controls independent of the caller's masked text comparison.
    # Include the Perp forwarder, the format error return and both branches.
    for site, expected in (
        (0x1877a46, "e855e6b8000fb64424103c09742e"),
        (0x2406104, "e817804bff4889d84883c4505bc3"),
        (0x18be19d, "c603064883c4185b415c415e415fc3"),
        (0x2684b84, "483daa2a000041bdaa2a00004c0f42e8"),
        (0x2684c53, "e8c89423ff488b8424b0000000"),
        (0x2684cb0, "4c896b084c89631048c7431800000000c60309"),
    ):
        body = bytes.fromhex(expected)
        need(t.read(site, len(body)) == body, "branch evidence")
        print("control", hex(site), body.hex())
    need(elf.rodata(t, 0x63f0a50, 6) == bytes.fromhex("ff2522d70f00"), "unwind stub")
    with elf.TARGET.open("rb") as f:
        obj = ema.ELFFile(f)
        mem, = [r for r in obj.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] == 0x64df508]
        need(mem["r_info_type"] == 6 and obj.get_section_by_name(".dynsym").get_symbol(
            mem["r_info_sym"]).name == "memcpy", "memcpy slot")
        slot, = [r for r in obj.get_section_by_name(".rela.plt").iter_relocations()
                 if r["r_offset"] == 0x64ee178]
        need(slot["r_info_type"] == 7 and obj.get_section_by_name(".dynsym").get_symbol(
            slot["r_info_sym"]).name == "_Unwind_Resume", "unwind slot")


def main(root, write):
    t, node = elf.Target(), ema.uw.load_target()
    print("node #115", elf.TARGET_SHA256, "pyelftools", ema.elftools.__version__)
    branches(t)
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in ema.GOT.items():
        if dest is None:
            continue
        need(ptr[slot] == dest, "GOT")
        print("GOT", hex(slot), hex(dest))
    for table, (method, dest, msg) in LABELS.items():
        need(elf.rodata(t, table, 32) == struct.pack("<4Q", 0, 0, 1, 0)
             and ptr[table+24] == method, "visitor table")
        code = t.read(method, t.fde_extent(method))
        need(code == bytes.fromhex("488b3e488b4608488b4018488d35") + struct.pack("<i", dest-method-18)
             + b"\xba" + struct.pack("<I", len(msg)) + b"\xff\xe0" and
             elf.rodata(t, dest, len(msg)) == msg, "visitor method")
        print("vtable", hex(table), hex(method), code.hex(), hex(dest), msg)
    records, bodies = [], bytearray()
    builds = [ema.definitions(root / v) for v in "ab"]
    for va in ROUTES:
        caller(t, va)
        first, second = [compare(t, node, ptr, units, va) for units in builds]
        need(first == second, "repeat")
        code, row = first
        row["source_offset"] = len(bodies)
        bodies.extend(code)
        records.append(row)
    retained_control(root, {KEY: bodies[:375], VEC: bodies[375:]})
    data, info = HERE/"bodies.bin", HERE/"records.json"
    if write:
        data.write_bytes(bodies)
        info.write_text(json.dumps({"records": records}, indent=2)+"\n", encoding="utf-8")
    need(data.read_bytes() == bodies and ema.stable(json.loads(info.read_bytes())["records"]) ==
         ema.stable(records), "archive")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
