"""Compare the complete #115 ReferenceOracle bin visitor and its selected callees."""
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-007-risk-reference-oracle-bin")
from compare import canonical, label, visitor
from check import elf, frame, need, read_build, uw

VA = 0x483cdf0
FREE, CLEAN, RESUME, OVERFLOW = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64df520
LENGTH = (0x6499d58, 0x64978f8, 0x47d2d20)
INVALID = (0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290)
NAV = (FREE, FREE, FREE, FREE, 0x64a36e8, 0x64df830)
ITER = (*NAV, 0x64a37a8, 0x64df830)
# #115 destinations, in actual object relocation order. The two map calls
# have equal instruction sequences but distinct destinations and vtables.
REFS = {
    VA: (*LENGTH, 0x588fd70, 0x58965e0, 0x649ab38, *INVALID, *LENGTH, *LENGTH,
         FREE, 0x51df460, 0x5247c20, 0x585d220, FREE, *((0x649cef8, OVERFLOW) * 3),
         FREE, RESUME, 0x487d200, 0x486d6f0, RESUME, CLEAN),
    0x47d2d20: (0x64df6c8, 0x57a6f70, 0x44a7ff, 0x4892290),
    0x588fd70: (0x64b1b90, *INVALID),
    0x58965e0: (0x64b1550, *INVALID),
    0x57a6f70: (),
    0x4892290: (0x64df6e8, 0x64df480, 0x64df508, 0x64df498),
    0x51df460: ITER,
    0x5247c20: (0x51ea0f0, FREE, 0x52431f0, 0x51ea0f0, 0x51c0d80, RESUME, CLEAN),
    0x585d220: (FREE, 0x52431f0, 0x52431f0, FREE, 0x57de0e0, CLEAN, 0x57de0e0,
                0x57defb0, RESUME, CLEAN, CLEAN),
    0x487d200: (FREE, 0x51df460),
    0x486d6f0: (0x5247c20, 0x585d220, FREE, FREE, RESUME),
    0x51ea0f0: ITER,
    0x52431f0: NAV,
    0x51c0d80: (0x51ea0f0, FREE, 0x52431f0, 0x51ea0f0),
    0x57de0e0: (0x52431f0, FREE),
    0x57defb0: (FREE, 0x52431f0, 0x57de0e0, RESUME, CLEAN),
    0x5c4f180: (),
    0x4d9bf80: (0x7c8753,),
    0x5941c70: (0x9385cf,),
    0x5c4f380: (0x945134, 0x64e0418, 0x436ea5, 0x64df6f0, 0x945237, 0x94521b,
                0x94520c, 0x64dfee8, 0x431ecc, 0x64df6f0, 0x45a068, 0x9451fe,
                0x64e0bc8, 0x94522a, 0x64ec4e8, 0x430e03, 0x64df6f0, 0x9451e8,
                0x64e0a98, 0x44c06b, 0x64df6f0, 0x5c4f100, 0x43e4a7, 0x64df6f0,
                0x94520f, 0x9451de, 0x458d38, 0x9451f2),
}
GOT = {FREE: 0x635de30, CLEAN: 0x1680cab, OVERFLOW: 0x1681da0,
       0x64dfed0: 0x5c4f380, 0x64df6c8: 0x1689420, 0x64df6e8: 0x141e3a0,
       0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df830: 0x1680c10,
       0x64e0418: 0x16896b0, 0x64df6f0: 0x1680500, 0x64dfee8: 0x168a370,
       0x64e0bc8: 0x1689590, 0x64ec4e8: 0x5c4f650, 0x64e0a98: 0x1689420}
VTABLES = {0x64978f8: 0x5c4f180, 0x649ab38: 0x4d9bf80,
           0x64b1b90: 0x5941c70, 0x64b1550: 0x5941c70}
DESCRIPTORS = {0x6499d58: 0x9115da, 0x649cef8: 0x4366e1,
               0x64a36e8: 0x43a956, 0x64a37a8: 0x43a956}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def inspect_target(t):
    lo, site = 0x4c0e870, 0x4c0f889
    caller = t.read(lo, t.fde_extent(lo))
    need(lo + len(caller) == 0x4c10f0d and [i.address for i in MD.disasm(caller, lo)
         if i.mnemonic == "call" and i.op_str == hex(VA)] == [site], "caller FDE and call")
    print("caller", hex(lo), hex(site), "cursor and call", t.read(site-39, 44).hex())
    old = Path("research/work-items/RE-007-risk-oracle-bin/bodies.bin").read_bytes()
    old_result = elf.bp.compare(old, t.read(VA, t.fde_extent(VA)), [])
    need(old_result["raw_equal_bytes"] == 376, "baseline")
    print("baseline", elf.sha(old), "raw 376/1064 without a mask")
    rel = t.secs[".rela.dyn"]
    links = {slot: dest for slot, kind, dest in struct.iter_unpack(
        "<QQq", elf.rodata(t, rel["addr"], rel["size"])) if kind == 8}
    for slot, dest in {**GOT, **DESCRIPTORS, **{v+24: f for v, f in VTABLES.items()}}.items():
        need(links[slot] == dest, "R_X86_64_RELATIVE")
        print("RELATIVE", hex(slot), hex(dest))
    stub = elf.rodata(t, RESUME, 16)
    need(stub[:2] == b"\xff\x25" and RESUME+6+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178,
         "unwind stub")
    with elf.TARGET.open("rb") as stream:
        image = ELFFile(stream)
        for table, slot, kind, name in [(".rela.plt", 0x64ee178, 7, "_Unwind_Resume"),
                                        (".rela.dyn", 0x64df508, 6, "memcpy")]:
            sec = image.get_section_by_name(table)
            symtab = image.get_section(sec["sh_link"])
            row, = [r for r in sec.iter_relocations() if r["r_offset"] == slot]
            need(row["r_info_type"] == kind and row["r_addend"] == 0
                 and symtab.get_symbol(row["r_info_sym"]).name == name, "import binding")
            print(table, hex(slot), name)


def place(body, fields, va, dests):
    placed = bytearray(body)
    for row, dest in zip(fields, dests, strict=True):
        i = row["offset"]
        kind = (9 if dest in GOT or dest == 0x64df508 else
                4 if dest in (set(REFS) | {RESUME}) - {0x57a6f70} else 2)
        need((row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
             and body[i:i+4] == bytes(4), "relocation")
        struct.pack_into("<i", placed, i, dest + row["addend"] - va - i)
    return bytes(placed)


def definition(objects, symbol):
    # A symbol can name a section, an object in a merged string section or
    # another unit's vtable. Preserve both offsets when following pointers.
    for obj in objects:
        sec = obj.get_section_by_name(symbol)
        if sec is not None:
            return obj, sec, 0, sec["sh_size"]
        for sym in obj.get_section_by_name(".symtab").get_symbol_by_name(symbol) or []:
            if isinstance(sym["st_shndx"], int):
                return obj, obj.get_section(sym["st_shndx"]), sym["st_value"], sym["st_size"]
    raise ValueError("unresolved data " + symbol)


def validate_data(t, objects, symbols):
    result = []
    for va in (*DESCRIPTORS, *VTABLES, 0x44a7ff, 0x44f07a):
        obj, sec, off, length = definition(objects, symbols[va])
        raw = sec.data()[off:off+length]
        need(raw and raw == elf.rodata(t, va, len(raw)), "data descriptor")
        dest = None
        if va in DESCRIPTORS or va in VTABLES:
            rel = obj.get_section_by_name(".rela" + sec.name)
            row, = rel.iter_relocations()
            need((row["r_offset"]-off, row["r_info_type"]) == (24 if va in VTABLES else 0, 1),
                 "object pointer")
            sym = obj.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"])
            if va in VTABLES:
                dest = VTABLES[va]
                need(row["r_addend"] == 0 and "Expected$GT$3fmt" in sym.name and
                     symbols.setdefault(dest, sym.name) == sym.name, "Expected method")
            else:
                dest = DESCRIPTORS[va]
                n, = struct.unpack_from("<Q", raw, 8)
                data = obj.get_section(sym["st_shndx"]).data()
                at = sym["st_value"] + row["r_addend"]
                text = data[at:at+n]
                need(text == elf.rodata(t, dest, n), "descriptor referent")
                if va == 0x6499d58:
                    need(text == b"struct ReferenceOracle with 4 elements", "visitor type")
                print("referent", hex(dest), n, elf.sha(text))
        result.append(dict(start=va, data=raw.hex(), destination=dest))
        print("data", hex(va), raw.hex(), hex(dest) if dest else "literal")
    return result


def jump_table(t, obj, symbol, code, va):
    sec = obj.get_section_by_name(symbol)
    rel = obj.get_section_by_name(".rela" + sec.name)
    placed = bytearray(sec.data())
    need(placed == bytes(72), "Unexpected table size")
    starts = {i.address for i in MD.disasm(code, va)}
    for n, row in enumerate(rel.iter_relocations()):
        sym = obj.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"])
        delta = row["r_addend"] - row["r_offset"]
        need(row["r_offset"] == 4*n and row["r_info_type"] == 2 and va+delta in starts and
             obj.get_section(sym["st_shndx"]).name == ".text." + symbol.removeprefix(".rodata."),
             "jump table relocation")
        struct.pack_into("<i", placed, n*4, va+delta-0x945134)
    need(n == 17 and placed == elf.rodata(t, 0x945134, 72), "jump table")
    print("Unexpected jump table 0x945134", placed.hex())
    return placed.hex()


def load_build(root):
    functions = read_build(root, "oracle")
    for path in sorted(root.glob("oracle.serde_core-*.rcgu.o")):
        for name, (code, rows) in elf.functions(path.read_bytes()).items():
            if "Expected$GT$3fmt" in name or "Unexpected$u20$as$u20$core..fmt..Display" in name:
                need(name not in functions, "duplicate serde method")
                functions[name] = code, rows, path
    return functions


def controls(t, body, fields):
    placed = place(body, fields, VA, REFS[VA])
    mask = {i for r in fields for i in range(r["offset"], r["offset"]+4)}
    for off in range(len(body)):
        mutated = bytearray(placed)
        mutated[off] ^= 1
        status = elf.bp.compare(body, mutated, elf.strip(fields))
        need(status["relocation_qualified"] == (off in mask) and mutated != placed, "bit flip")
    for i, dest in enumerate(REFS[VA]):
        # Address changes must be rejected even when the same opcode remains.
        off = fields[i]["offset"]
        bad = bytearray(placed)
        struct.pack_into("<i", bad, off, dest+1-4-VA-off)
        need(elf.bp.compare(body, bad, elf.strip(fields))["relocation_qualified"] and
             bad != placed, "destination mutation")
        altered = [dict(row) for row in fields]
        altered[i]["addend"] += 1
        try:
            place(body, altered, VA, REFS[VA])
        except ValueError:
            continue
        raise ValueError("permitted addend change")
    for delta in (-1, 1):
        need(t.read(VA+delta, len(body)) != placed, "boundary shift")
    print("rejected changes", len(body)-len(mask), "outside,", len(mask),
          "inside RELA by placement,", len(fields), "destinations and addends, two shifts")


def negative(root, t, primary):
    functions = read_build(root / "drop", "oracle")
    body, fields, _ = functions[visitor(functions)]
    need(body == primary, "negative visitor")
    misses = []
    for i, expected in [(17, 938), (18, 206), (19, 278)]:
        addr = REFS[VA][i]
        source, rows, _ = functions[fields[i]["symbol"].removeprefix(".text.")]
        captured = t.read(addr, t.fde_extent(addr))
        need(len(source) == expected, "negative helper size")
        outside = None
        if len(source) == len(captured):
            outside = len(elf.bp.compare(source, captured, elf.strip(rows))["non_relocation_difference_offsets"])
            need(outside == 768, "negative iterator")
        print("drop_only", hex(addr), len(source), "vs", len(captured), "outside", outside)
        print("source", source.hex())
        misses.append(dict(start=addr, source_length=len(source), source_body_sha256=elf.sha(source),
                           target_length=len(captured), outside=outside, source_fields=rows))
    return misses


def compare(root, t):
    node = uw.load_target()
    a, b = (load_build(root / k) for k in ("a", "b"))
    sym = visitor(a)
    need(visitor(b) == sym, "same visitor")
    primary = a[sym][0]
    records = []
    symbols = {VA: sym}
    objects = [ELFFile(BytesIO(path.read_bytes())) for path in sorted((root/"a").glob("oracle.oracle.*.rcgu.o"))]
    for va, destinations in REFS.items():
        if va == 0x5c4f180:
            descriptors = validate_data(t, objects, symbols)
        name = symbols[va]
        code, rows, path = a[name]
        captured = t.read(va, t.fde_extent(va))
        need((code, rows) == b[name][:2] and len(code) == len(captured), "same two builds and extent")
        for r, dest in zip(rows, destinations, strict=True):
            referent = r["symbol"].removeprefix(".text.")
            if dest == 0x64dfed0:
                dest = GOT[dest]
            need(symbols.setdefault(dest, referent) == referent, "inconsistent binding " + hex(dest))
        metrics = elf.bp.compare(code, captured, elf.strip(rows))
        need(metrics["relocation_qualified"] and place(code, rows, va, destinations) == captured,
             "placed function " + hex(va))
        obj = frame(path, name)
        target = node.frame(va)
        need(obj == frame(b[name][2], name), "repeated unwind")
        for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
            need(obj[key] == target[key], "unwind " + hex(va) + " " + key)
        print(hex(va), label(name), "raw", metrics["raw_equal_bytes"], "/", len(code),
              "RELA", len(rows), "outside", metrics["equal_non_relocation_bytes"], "placed", len(code),
              "FDE", hex(target["fde"]), "unwind equal")
        print("source", code.hex())
        print("target", captured.hex())
        if va == VA:
            need((len(code), len(rows), metrics["raw_equal_bytes"]) == (1064, 33, 940), "visitor")
            print("field kinds", sorted(Counter(row["kind"] for row in rows).items()))
            print("CIE", obj["cie"].hex(), "CFA", obj["cfa"].hex(), "personality", obj["personality"])
            print("LSDA", hex(target["lsda_va"]), obj["lsda"].hex(), "sites", obj["sites"])
            controls(t, code, rows)
        if va in (0x4d9bf80, 0x5941c70):
            _, section, offset, size = definition(objects, rows[0]["symbol"])
            text = section.data()[offset:offset+size]
            need(len(text) == 29 and text == elf.rodata(t, destinations[0], 29), "expectation text")
            print("Expected", hex(va), text)
        if va == 0x5c4f380:
            jump = jump_table(t, ELFFile(BytesIO(path.read_bytes())), rows[0]["symbol"], code, va)
        row = dict(start=va, end=va+len(code), symbol=name, source_body_sha256=elf.sha(code),
                   target_body_sha256=elf.sha(captured), fde=target["fde"],
                   relocations=elf.resolve(rows, captured, va), **metrics)
        if va == VA:
            row["source_offset"] = 0
        records.append(row)
    need(len({symbols[va] for va in REFS}) == len(REFS), "merged helper names")
    print("selected functions", len(records), "bytes", sum(r["bytes"] for r in records),
          "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["equal_non_relocation_bytes"] for r in records))
    return primary, dict(target="node115", sha256=elf.TARGET_SHA256, records=records, data=descriptors,
                         unexpected_table=jump, negative=negative(root, t, primary))


def main(root, write):
    t = elf.Target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0], "capstone", cs.__version__,
          "pyelftools", elftools.__version__)
    inspect_target(t)
    primary, report = compare(root, t)
    for name, raw in [("bodies.bin", primary), ("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE / name
        if write:
            path.write_bytes(raw)
        saved = path.read_bytes()
        if name == "records.json":
            need(canonical(json.loads(saved)) == canonical(report), "replay record")
        else:
            need(raw == saved, "replay body")
        print(name, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
