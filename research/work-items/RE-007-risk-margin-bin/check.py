"""Static node #115 evidence. No captured instructions are executed."""
import argparse
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ["tools", "research/work-items/RE-007-node115-risk-question-entry"]
import verify as elf
import unwind_compare_115 as uw

HERE = Path(__file__).resolve().parent
VA = 0x4823c60
LENGTH = 0x47d2d20
CUSTOM = 0x4892290
DISPLAY = 0x57a6f70
STRING = 0x5891f90
TIERS = 0x58982c0
BAD_TYPE = (0x64dfed0, DISPLAY, 0x44f07a, CUSTOM)
DEST = {
    VA: (0x6499b08, 0x64978f8, LENGTH, STRING, TIERS, 0x649ae78, *BAD_TYPE,
         0x6499b08, 0x64978f8, LENGTH, 0x64df4a0, 0x64df4a0,
         *((0x649cef8, 0x64df520) * 3), 0x64df4a0, 0x64df4a0, 0x63f0a50),
    LENGTH: (0x64df6c8, DISPLAY, 0x44a7ff, CUSTOM),
    CUSTOM: (0x64df6e8, 0x64df480, 0x64df508, 0x64df498),
    DISPLAY: (),
    STRING: (0x64b4fd0, *BAD_TYPE),
    TIERS: (0x64b3d70, *BAD_TYPE),
    0x5942330: (0x459940,), 0x5941d10: (0x937cd5,), 0x4d9c490: (0x7c80ce,),
}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def read_build(root, name):
    funcs = {}
    for path in sorted(root.glob(f"{name}.{name}.*.rcgu.o")):
        obj = path.read_bytes()
        for sym, (body, rel) in elf.functions(obj).items():
            need(sym not in funcs, "duplicate function")
            funcs[sym] = body, rel, path
    return funcs


def linked(source, rel, addr):
    placed = bytearray(source)
    for row, dest in zip(rel, DEST[addr], strict=True):
        off = row["offset"]
        need(row["width"] == 4 and row["kind"] in (2, 4, 9)
             and row["addend"] == -4 and source[off:off+4] == bytes(4), "RELA")
        struct.pack_into("<i", placed, off, dest + row["addend"] - addr - off)
    return bytes(placed)


def frame(path, sym):
    obj = uw.Object(path.read_bytes())
    (_, section, off, _), = [f for f in obj.functions() if sym in f[0]]
    return obj.frame(section, off)


def compare(addr, sym, pair, node, target):
    (body, rel, path), (repeat, rel2, path2) = pair
    need((body, rel) == (repeat, rel2), "second build")
    extent = target.fde_extent(addr)
    raw = target.read(addr, extent)
    need(len(body) == extent, "FDE vs STT_FUNC")
    result = elf.bp.compare(body, raw, elf.strip(rel))
    need(result["relocation_qualified"] or result["raw_equal"], "text")
    need(linked(body, rel, addr) == raw, "destination")
    print(hex(addr), sym, extent, "raw", result["raw_equal_bytes"], "RELA", len(rel),
          "outside", result["equal_non_relocation_bytes"], "placed", extent)
    print("object", body.hex())
    print("target", raw.hex())
    if addr in (VA, LENGTH, CUSTOM):
        a = frame(path, sym)
        b = frame(path2, sym)
        t = node.frame(addr)
        need(a == b, "recompiled frame")
        for key in ("range", "cie", "personality", "cfa", "lsda", "types", "sites", "filters"):
            need(a[key] == t[key], key)
        print("FDE", hex(t["fde"]), "CFA", a["cfa"].hex(), "LSDA", a["lsda"].hex() if a["lsda"] else None,
              "sites", a["sites"], "personality", a["personality"])
    if addr == VA:
        mask = {i for row in rel for i in range(row["offset"], row["offset"] + 4)}
        need((extent, len(mask), result["raw_equal_bytes"]) == (844, 96, 750), "metrics")
        for i in range(extent):
            bad = bytearray(raw)
            bad[i] ^= 1
            masked = elf.bp.compare(body, bytes(bad), elf.strip(rel))
            need(masked["relocation_qualified"] == (i in mask), "mask control")
            need(linked(body, rel, addr) != bad, "placement control")
        for delta in (-1, 1):
            need(target.read(addr+delta, extent) != linked(body, rel, addr), "shift")
        print("rejected 748 changes outside RELA and 96 inside by placement, two shifts")
    return dict(start=addr, end=addr+extent, symbol=sym, relocations=elf.resolve(rel, raw, addr),
                source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw), **result)


def data(t):
    sec = t.secs[".rela.dyn"]
    links = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for va, dest in [(0x6499b08, 0x910a10), (0x649cef8, 0x4366e1),
                     (0x64dfed0, 0x5c4f380), (0x64df4a0, 0x635de30), (0x64df520, 0x1681da0),
                     (0x64df6c8, 0x1689420), (0x64df6e8, 0x141e3a0), (0x64df480, 0x6355830),
                     (0x64df498, 0x141e264)]:
        need(links[va] == dest, "dynamic relocation")
        print("RELATIVE", hex(va), hex(dest))
    for va, size, align, method in [(0x64978f8, 16, 8, 0x5c4f180), (0x649ae78, 0, 1, 0x4d9c490),
                                    (0x64b4fd0, 0, 1, 0x5942330), (0x64b3d70, 0, 1, 0x5941d10)]:
        need(elf.rodata(t, va, 24) == struct.pack("<QQQ", 0, size, align)
             and links[va+24] == method, "vtable")
        print("vtable", hex(va), size, align, hex(method))
    for va, literal in [(0x910a10, b"struct MarginTableSerde with 3 elements"),
                        (0x7c80ce, b"tuple struct Token"), (0x459940, b"a string"),
                        (0x937cd5, b"a sequence"), (0x6499b10, struct.pack("<Q", 39)),
                        (0x649cf00, struct.pack("<QII", 64, 1096, 17))]:
        need(elf.rodata(t, va, len(literal)) == literal, "literal")
        print(hex(va), literal)
    need(elf.rodata(t, 0x4366e1, 64).endswith(b"serde_core/src/de/value.rs"), "location")


def string_data(obj, root, symbol):
    local = obj.get_section_by_name(symbol)
    if local is not None:
        return local.data()
    # The String visitor imports its expectation from serde_core.
    found = []
    for file in root.glob("fields.serde_core-*.rcgu.o"):
        with file.open("rb") as f:
            unit = ELFFile(f)
            table = unit.get_section_by_name(".symtab")
            if table is None:
                continue
            for sym in table.get_symbol_by_name(symbol) or []:
                if sym["st_shndx"] != "SHN_UNDEF":
                    off = sym["st_value"]
                    data = unit.get_section(sym["st_shndx"]).data()
                    found.append(data[off:off+sym["st_size"]])
    value, = found
    return value


def check_expected(t, funcs, records):
    """Follow the three object-side Expected pointers to their own methods."""
    by_addr = {r["start"]: r for r in records}
    for parent, offset, method, length in [(VA, 310, 0x4d9c490, 18),
                                           (STRING, 35, 0x5942330, 8),
                                           (TIERS, 35, 0x5941d10, 10)]:
        if parent not in by_addr:
            continue
        row = by_addr[parent]
        field, = [r for r in row["relocations"] if r["offset"] == offset]
        target_method = by_addr[method]
        with funcs[row["symbol"]][2].open("rb") as stream:
            o = ELFFile(stream)
            name = field["symbol"]
            vt = o.get_section_by_name(name)
            need(vt.data() == struct.pack("<QQQQ", 0, 0, 1, 0), "object vtable")
            links = o.get_section_by_name(".rela" + name)
            link, = links.iter_relocations()
            need((link["r_offset"], link["r_info_type"], link["r_addend"]) == (24, 1, 0),
                 "method relocation")
            sym = o.get_section(links["sh_link"]).get_symbol(link["r_info_sym"])
            section = o.get_section(sym["st_shndx"]).name
            need(section == ".text." + target_method["symbol"], "method symbol")
            literal, = target_method["relocations"]
            raw = string_data(o, funcs[row["symbol"]][2].parent, literal["symbol"])
            need(len(raw) == length and raw == elf.rodata(t, int(literal["resolved"], 16), length),
                 "method text")
            print("Expected", hex(parent), hex(method), raw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    node = uw.load_target()
    print("node #115", elf.TARGET_SHA256)
    site = 0x4b7a9f0
    need(0x4b79c70 + t.fde_extent(0x4b79c70) == 0x4b7b70d
         and t.read(site, 5) == b"\xe8" + struct.pack("<i", VA-site-5), "caller")
    print("direct call", hex(site), t.read(site, 5).hex(), hex(VA))
    data(t)
    records = []
    for name, entries in [
        ("mt", [(VA, "5table17h"), (LENGTH, "14invalid_length"), (CUSTOM, "6custom17h"),
                (DISPLAY, "Display$GT$3fmt"), (0x4d9c490, "Expected$GT$3fmt")]),
        ("fields", [(STRING, "6string17h"), (TIERS, "5tiers17h"), (CUSTOM, "6custom17h"),
                    (0x5942330, "Expected$GT$3fmt"), (0x5941d10, "Expected$GT$3fmt")]),
    ]:
        print("build", name)
        a, b = [read_build(path, name) for path in args.builds]
        for addr, pattern in entries:
            sym, = [s for s, (body, rel, _) in a.items() if pattern in s
                    and len(body) == t.fde_extent(addr)
                    and linked(body, rel, addr) == t.read(addr, len(body))]
            row = compare(addr, sym, (a[sym], b[sym]), node, t)
            records.append(dict(build=name, **row))
            if addr == VA:
                primary = a[sym][0]
                records[-1]["source_offset"] = 0
                for idx in (3, 4):
                    child = row["relocations"][idx]["symbol"]
                    need("visit_u64" in child and len(a[child][0]) == 102, "field control")
                    print("main field control", child, 102, "vs", 114)
        subset = [r for r in records if r["build"] == name]
        for funcs in (a, b):
            check_expected(t, funcs, subset)
    need(t.blob.count(primary[:44]) == 1, "prefix multiplicity")
    payload = dict(target="node115", sha256=elf.TARGET_SHA256, records=records)
    for file, blob in [("bodies.bin", primary),
                       ("records.json", (json.dumps(payload, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/file).write_bytes(blob)
        need((HERE/file).read_bytes() == blob, file)
        print(file, elf.sha(blob))


if __name__ == "__main__":
    main()
