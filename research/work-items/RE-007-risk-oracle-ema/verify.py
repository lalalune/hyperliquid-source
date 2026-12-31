"""RE-007 #3916. Trace the two EMA readers from independently rebuilt Oracle roots."""
from collections import defaultdict
from pathlib import Path
import io
import json
import re
import struct
import sys

import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

HERE = Path(__file__).resolve().parent
PX, MID = 0x2d17770, 0x2ffba20
# (Caller VA, all displacement offsets to next symbol). Last row is the new FDE.
PATHS = {
    "ab": [(0x1b2a7f0, [0x3ef, 0x22a5]), (0x1a38190, [0x1e4]),
           (0x27e9750, [0xea]), (0x1a03590, [0x70a]), (PX, [])],
    "cd": [(0x31d2240, [0x5bf, 0x20b5]), (0x3373a10, [0xcb8]), (MID, [])],
}
EXPECTED = {
    PX: [0x616a72, 0x17c7090],
    MID: [0x6464db0, 0x64624d0, 0x2f7fe90, 0x3601d00, 0x38dc7d0,
          0x6464db0, 0x64624d0, 0x2f7fe90, 0x64df4a0, 0x3906900,
          0x6473f88, 0x64df520, 0x6473f88, 0x64df520, 0x30067f0, 0x63f0a50, 0x64df4c0],
}
GOT = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
VALUE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs"
DESC = b"struct MidToSpotOracleEmaTracker with 2 elements"
DATA = {0x616a72: b"PxEmaTracker", 0x6464db0: struct.pack("<QQ", 0, len(DESC)),
        0x64624d0: struct.pack("<4Q", 0, 16, 8, 0),
        0x6473f88: struct.pack("<QQII", 0, len(VALUE), 1096, 17)}
INNER = {0x6464db0: (0, 0x79754b, DESC), 0x6473f88: (0, 0x4366e1, VALUE),
         0x64624d0: (24, 0x5c4f180, None)}


def name(r):
    return r["symbol"].removeprefix(".text.")


def definitions(directory):
    result = defaultdict(list)
    for pattern in ("probe.probe.*rcgu.o", "probe.state.*rcgu.o"):
        for path in sorted(directory.glob(pattern)):
            for s, (b, rows) in elf.functions(path.read_bytes()).items():
                result[s].append((b, rows, path))
    return result


def pick(units, symbol, caller):
    local = [x for x in units[symbol] if x[2] == caller]
    unit, = local or units[symbol]
    return unit


def trace(t, units, route):
    root = route[0][0]
    sym, = [s for s, copies in units.items()
            if "9any_inner" in s and len(copies[0][0]) == t.fde_extent(root)]
    path = None
    for i, (va, sites) in enumerate(route):
        code, rows, path = pick(units, sym, path)
        raw = t.read(va, t.fde_extent(va))
        need(len(code) == len(raw), "trace extent")
        stats = elf.bp.compare(code, raw, elf.strip(rows))
        need(stats["relocation_qualified"], "trace text")
        if not sites:
            return sym, code, rows, path, raw, stats
        dest = route[i+1][0]
        calls = [r for r in elf.resolve(rows, raw, va) if r["resolved"] == hex(dest)]
        need([r["offset"] for r in calls] == sites and len(set(map(name, calls))) == 1, "xref")
        for r in calls:
            j = r["offset"]
            need((r["kind"], r["addend"], code[j-1:j+4]) == (4, -4, b"\xe8"+bytes(4)), "call")
            need(raw[j-1:j+4] == b"\xe8"+struct.pack("<i", dest-va-j-4), "rel32")
            print("caller", hex(va), len(raw), elf.sha(code), elf.sha(raw),
                  hex(va+j-1), raw[j-1:j+4].hex(), "->", hex(dest))
        sym = name(calls[0])


def place(code, rows, va, targets):
    out, bound = bytearray(code), {}
    for r, dest, pin in zip(rows, targets, EXPECTED[va], strict=True):
        j = r["offset"]
        kind = 2 if pin in DATA else 9 if pin in GOT else 4
        need((r["width"], r["kind"], r["addend"], code[j:j+4]) ==
             (4, kind, -4, bytes(4)), "operand")
        need(bound.setdefault(name(r), dest) == dest, "split symbol")
        struct.pack_into("<i", out, j, dest-4-va-j)
    return bytes(out)


def check_data(t, ptr, path, sym, rows, targets):
    with path.open("rb") as f:
        obj = ELFFile(f)
        tab = obj.get_section_by_name(".symtab")
        rel = obj.get_section_by_name(".rela.text." + sym)
        for r, dest, item in zip(rows, targets, rel.iter_relocations(), strict=True):
            need(r["offset"] == item["r_offset"], "field order")
            if dest not in DATA:
                continue
            ref = tab.get_symbol(item["r_info_sym"])
            owner, symbols = obj, tab
            if ref["st_shndx"] == "SHN_UNDEF":
                # The checked-add Location lives in another ThinLTO unit.
                hits = []
                for other in path.parent.glob("probe.*rcgu.o"):
                    buf = other.read_bytes()
                    if ref.name.encode() not in buf:
                        continue
                    unit = ELFFile(io.BytesIO(buf))
                    syms = unit.get_section_by_name(".symtab")
                    for x in syms.get_symbol_by_name(ref.name) or []:
                        if x["st_shndx"] != "SHN_UNDEF":
                            hits.append((unit, syms, x))
                (owner, symbols, ref), = hits
            sec = owner.get_section(ref["st_shndx"])
            body = sec.data()
            need(ref["st_value"] == 0 and body == DATA[dest] == elf.rodata(t, dest, len(body)),
                 f"data {dest:#x}")
            print("data", hex(dest), body.hex())
            sub = owner.get_section_by_name(".rela" + sec.name)
            if dest not in INNER:
                need(sub is None, "unexpected pointer")
                continue
            off, addr, literal = INNER[dest]
            child, = sub.iter_relocations()
            need((child["r_info_type"], child["r_offset"], ptr[dest+off]) == (1, off, addr),
                 "dynamic slot")
            target = symbols.get_symbol(child["r_info_sym"])
            print("pointer", hex(dest+off), hex(addr), literal)
            if literal is None:
                need("8Expected3fmt" in target.name and child["r_addend"] == 0, "Expected::fmt")
            else:
                payload = owner.get_section(target["st_shndx"]).data()
                start = target["st_value"] + child["r_addend"]
                need(start >= 0 and payload[start:start+len(literal)] == literal ==
                     elf.rodata(t, addr, len(literal)), "slice")


def unwind(node, path, sym, va):
    built, target = frame(path, sym), node.frame(va)
    print("FDE", hex(target["fde"]), "LSDA", target.get("lsda_va"))
    for key in ("range", "cie", "cfa", "lsda", "personality", "sites", "filters", "types"):
        need(built[key] == target[key], key)
        value = built[key]
        print(key, value.hex() if isinstance(value, bytes) else value)


def helpers(t, units, rows, targets, caller):
    seen = set()
    for r, addr in zip(rows, targets, strict=True):
        if addr in seen or r["kind"] != 4 or addr == 0x63f0a50:
            continue
        seen.add(addr)
        b, rel, _ = pick(units, name(r), caller)
        raw = t.read(addr, t.fde_extent(addr))
        print("helper", hex(addr), len(b), len(raw), elf.sha(b), elf.sha(raw))
        if addr == 0x3906900:
            need((len(b), len(raw)) == (958, 938), "iterator negative")
            continue
        need(len(b) == len(raw) and elf.bp.compare(b, raw, elf.strip(rel))["relocation_qualified"],
             "helper text")
        if addr in (0x3601d00, 0x38dc7d0):
            vtable = 0x6466a40 if addr == 0x3601d00 else 0x646c510
            need([int(x["resolved"], 16) for x in elf.resolve(rel, raw, addr)] ==
                 [vtable, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740], "error arguments")
            need(raw[-16:] == bytes.fromhex("48c703010000004889d84883c4505bc3"), "error tag")


def controls(t, code, rows, va, raw):
    dest = EXPECTED[va]
    linked = place(code, rows, va, dest)
    need(linked == raw, "placed")
    for delta in (-1, 1):
        need(t.read(va+delta, len(raw)) != linked, "shift")
    for i in range(len(dest)):
        changed = dest.copy()
        changed[i] += 1
        try:
            bad = place(code, rows, va, changed)
        except ValueError as e:
            need(str(e) == "split symbol", "wrong rejection")
        else:
            need(bad != raw, "redirect")
    mask = {j for r in rows for j in range(r["offset"], r["offset"]+4)}
    for j in range(len(raw)):
        bad = bytearray(raw)
        bad[j] ^= 1
        need(bad != linked, "mutation")
        need(elf.bp.compare(code, bytes(bad), elf.strip(rows))["relocation_qualified"] ==
             (j in mask), "mask boundary")
    print("rejected", len(dest), "redirects", len(raw), "flips", len(mask), "in fields, 2 shifts")


def error_paths(t, ptr):
    for table, method, addr, msg in (
            (0x6466a40, 0x36cce90, 0x79dccb, b"a map or a sequence of tuples"),
            (0x646c510, 0x38dbb20, 0x468871, b"struct ErrDurGuard")):
        need(elf.rodata(t, table, 32) == struct.pack("<4Q", 0, 0, 1, 0)
             and ptr[table+24] == method, "error vtable")
        raw = t.read(method, t.fde_extent(method))
        need(raw == bytes.fromhex("488b3e488b4608488b4018488d35") +
             struct.pack("<i", addr-method-18) + b"\xba" + struct.pack("<I", len(msg)) + b"\xff\xe0"
             and elf.rodata(t, addr, len(msg)) == msg, "expectation")
        print("vtable", hex(table), hex(method), raw.hex(), hex(addr), msg)
    setup = t.read(0x33746a0, 44)
    need(setup == bytes.fromhex("4889b424e00000004889bc24e800000048c78424f000000000000000"
                                "488db424e00000004889dfe85473c8ff"), "iterator setup")
    print("iterator", hex(0x33746a0), setup.hex())
    need(elf.rodata(t, 0x63f0a50, 6) == bytes.fromhex("ff2522d70f00"), "unwind stub")
    with elf.TARGET.open("rb") as f:
        obj = ELFFile(f)
        r, = [r for r in obj.get_section_by_name(".rela.plt").iter_relocations()
              if r["r_offset"] == 0x64ee178]
        need(r["r_info_type"] == 7 and obj.get_section_by_name(".dynsym").get_symbol(
            r["r_info_sym"]).name == "_Unwind_Resume", "unwind slot")


def compare(t, node, ptr, directory, route):
    units = definitions(directory)
    va = route[-1][0]
    sym, code, rows, path, raw, stats = trace(t, units, route)
    need(("PxEmaTracker$GT$11deserialize" if va == PX else
          "MidToSpotOracleEmaTracker") in sym and (va == PX or "9visit_seq" in sym), "symbol")
    print(hex(va), len(code), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "fields", len(rows))
    print("source", code.hex())
    print("target", raw.hex())
    unwind(node, path, sym, va)
    controls(t, code, rows, va, raw)
    check_data(t, ptr, path, sym, rows, EXPECTED[va])
    helpers(t, units, rows, EXPECTED[va], path)
    for r, addr in zip(rows, EXPECTED[va], strict=True):
        r["resolved"] = hex(addr)
        print("RELA", hex(va+r["offset"]), r["kind"], r["addend"], hex(addr))
    return code, dict(start=va, end=va+len(raw), target="node115", sha256=elf.TARGET_SHA256,
                      symbol=sym, relocations=rows, source_body_sha256=elf.sha(code),
                      target_body_sha256=elf.sha(raw), **stats)


def stable(records):
    ids = {}
    def token(m):
        return "#" + str(ids.setdefault(m.group(), len(ids))) + "#"
    def visit(x):
        if isinstance(x, list):
            return [visit(v) for v in x]
        if isinstance(x, dict):
            return {k: re.sub(r"17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}\.\d+|\.llvm\.\d+", token, v)
                    if k == "symbol" else visit(v) for k, v in x.items()}
        return x
    return visit(records)


def main(root, write):
    t, node = elf.Target(), uw.load_target()
    print("node #115", elf.TARGET_SHA256, "pyelftools", elftools.__version__)
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in GOT.items():
        need(ptr[slot] == dest, "GOT")
        print("RELATIVE", hex(slot), hex(dest))
    error_paths(t, ptr)
    records, bodies = [], bytearray()
    for variants, route in PATHS.items():
        a, b = [compare(t, node, ptr, root / v, route) for v in variants]
        need(a == b, "repeat")
        code, row = a
        row["source_offset"] = len(bodies)
        bodies.extend(code)
        records.append(row)
    data, info = HERE/"bodies.bin", HERE/"records.json"
    if write:
        data.write_bytes(bodies)
        info.write_text(json.dumps({"records": records}, indent=2, sort_keys=True)+"\n")
    need(data.read_bytes() == bodies and stable(json.loads(info.read_bytes())["records"]) ==
         stable(records), "archive")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
