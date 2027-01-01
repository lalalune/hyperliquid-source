"""Static comparison of the derived ReferenceOracle binary sequence reader."""
import json
import re
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

HERE = Path(__file__).resolve().parent
LENGTH = (0x641f360, 0x641ce90, 0x17fbb40)
FREE = 0x64df4a0
DEST = (*LENGTH, 0x27285f0, 0x27262f0, *LENGTH, 0x247ce70, 0x24fb480, FREE,
        0x2752b60, *LENGTH, FREE, 0x2728970, 0x2441210, FREE, 0x24500a0,
        *((0x642e2b8, 0x64df520) * 4), 0x18aa6a0, FREE, 0x63f0a50,
        0x18a9250, 0x18991a0, 0x63f0a50, 0x64df4c0)
SECOND_LENGTH = (0x6464930, 0x64624d0, 0x2f7fe90)
SECOND_DEST = (
    *SECOND_LENGTH, 0x3600070, 0x35fed60, *SECOND_LENGTH, 0x39371d0, 0x42087d0,
    0x4532720, 0x4532720, FREE, *SECOND_LENGTH, FREE, 0x3604580, 0x3905a40,
    FREE, 0x3910260, *((0x6473f88, 0x64df520) * 4), 0x3032e70, 0x4532720,
    FREE, 0x63f0a50, 0x64df4c0, 0x3031880, 0x3021080, 0x63f0a50, 0x64df4c0,
)
EXPECTED = b"struct ReferenceOracle with 4 elements"


def place(body, fields, va, targets):
    linked = bytearray(body)
    symbols = {}
    for row, dest in zip(fields, targets, strict=True):
        i = row["offset"]
        need(row["width"] == 4 and row["addend"] == -4 and body[i:i+4] == bytes(4), "RELA")
        kind = 2 if dest in (*targets[:2], 0x642e2b8, 0x6473f88) else 9 if dest in (FREE, 0x64df520, 0x64df4c0) else 4
        need(row["kind"] == kind and symbols.setdefault(row["symbol"], dest) == dest, "binding")
        struct.pack_into("<i", linked, i, dest - 4 - va - i)
    need(len(symbols) == len(set(targets)), "distinct targets")
    return bytes(linked)


def object_data(root, symbol):
    for path in sorted(root.glob("probe.probe.*.rcgu.o")):
        with path.open("rb") as fd:
            obj = ELFFile(fd)
            tab = obj.get_section_by_name(".symtab")
            sec = obj.get_section_by_name(symbol)
            if not sec:
                for sym in tab.get_symbol_by_name(symbol) or ():
                    if isinstance(sym["st_shndx"], int):
                        sec = obj.get_section(sym["st_shndx"])
            if sec:
                row, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
                need(row["r_info_type"] == 1 and row["r_addend"] == 0, "pointer")
                sym = tab.get_symbol(row["r_info_sym"])
                dest = sym.name
                if isinstance(sym["st_shndx"], int):
                    dest = obj.get_section(sym["st_shndx"]).data()
                return sec.data(), row["r_offset"], dest
    raise ValueError("missing object data")


def data(t, root, fields, second):
    if second:
        descriptor, formatter, _ = SECOND_LENGTH
        location, literal, loc_field = 0x6473f88, 0x796273, 21
        visitors = [(0x3600070, 0x6466260), (0x35fed60, 0x6465920),
                    (0x42087d0, 0x6483398), (0x3604580, 0x64665e0)]
        map_method, map_text, config_method = 0x36cce90, 0x79dccb, 0x42291c0
    else:
        descriptor, formatter, _ = LENGTH
        location, literal, loc_field = 0x642e2b8, 0x5cb9d6, 20
        visitors = [(0x27285f0, 0x6438658), (0x27262f0, 0x6438cd8),
                    (0x2752b60, 0x6439b58), (0x2728970, 0x64390b8)]
        map_method, map_text, config_method = 0x2772ff0, 0x5f7437, 0x2773110

    def read(va, size):
        return elf.rodata(t, va, size)

    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", read(sec["addr"], sec["size"])) if k == 8}
    for a, dest in [(descriptor, literal), (location, 0x4366e1), (FREE, 0x635de30),
                    (0x64df520, 0x1681da0), (0x64df4c0, 0x1680cab), (0x64dfed0, 0x5c4f380)]:
        need(ptr[a] == dest, "RELATIVE")
        print("RELATIVE", hex(a), hex(dest))
    desc, vt, loc = [object_data(root, fields[i]["symbol"]) for i in (0, 1, loc_field)]
    need(desc == (read(descriptor, 16), 0, EXPECTED)
         and read(literal, 38) == EXPECTED and desc[0] == struct.pack("<QQ", 0, 38), "Expected")
    need(vt[:2] == (read(formatter, 32), 24) and "Expected$GT$3fmt" in vt[2], "Expected fmt")
    need(loc[0] == struct.pack("<QQII", 0, len(loc[2])-1, 1096, 17) and loc[1] == 0
         and loc[2].endswith(b"serde_core-1.0.229/src/de/value.rs\0"), "object Location")
    need(read(location, 24) == struct.pack("<QQII", 0, 64, 1096, 17)
         and read(0x4366e1, 64).endswith(b"serde_core/src/de/value.rs"), "Location")
    print(EXPECTED, label(vt[2]), "value.rs:1096:17 object path bytes", len(loc[2])-1, "target", 64)
    need(read(formatter, 24) == struct.pack("<QQQ", 0, 16, 8)
         and ptr[formatter+24] == 0x5c4f180, "formatter")
    print("vtable", hex(formatter), 16, 8, hex(ptr[formatter+24]))
    for idx, (a, vt) in enumerate(visitors):
        method = config_method if idx == 2 else map_method
        need(a+43+struct.unpack("<i", t.read(a+39, 4))[0] == vt, "visitor binding")
        need(read(vt, 24) == struct.pack("<QQQ", 0, 0, 1) and ptr[vt+24] == method, "vtable")
        print("visitor", hex(a), "vtable", hex(vt), 0, 1, hex(method))
    for a, literal, text in [(map_method, map_text, b"a map or a sequence of tuples"),
                             (config_method, 0x7c8753, b"struct ReferenceOracleConfigs")]:
        raw = t.read(a, t.fde_extent(a))
        need(len(raw) == 25 and a+18+struct.unpack_from("<i", raw, 14)[0] == literal
             and read(literal, len(text)) == text, "method")
        print(hex(a), raw.hex(), hex(literal), text)


def canonical(record):
    # Compare the alias pattern as well as symbol paths across different Cargo roots.
    seen = {}
    def visit(obj):
        if isinstance(obj, list):
            return [visit(x) for x in obj]
        if isinstance(obj, dict):
            return {k: symbol(x) if k == "symbol" else visit(x) for k, x in obj.items()}
        return obj
    def symbol(name):
        path = re.sub(r"17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}\.\d+|\.llvm\.\d+", "#", name)
        return path, seen.setdefault(name, len(seen))
    return visit(record)


def label(symbol):
    return re.sub(r"17h[0-9a-f]{16}E|\.llvm\.\d+", "", symbol)


def visitor(functions):
    sym, = [s for s in functions if "ReferenceOracle$GT$..deserialize..__Visitor" in s
            and "9visit_seq17h" in s and any("8visit_u8" in r["symbol"] for r in functions[s][1])]
    return sym


def alternate_helpers(t, root):
    # Separate builds only. Resolve each child through its parent call.
    records = []
    for variant, index, addr in [("tree", 8, 0x39371d0), ("slice", 16, 0x4532720),
                                 ("c", 18, 0x2441210), ("c", 20, 0x24500a0)]:
        functions = read_build(root/variant, "probe")
        parent, fields, _ = functions[visitor(functions)]
        symbol = fields[index]["symbol"].removeprefix(".text.")
        code, reloc, _ = functions[symbol]
        captured = t.read(addr, t.fde_extent(addr))
        stats = elf.bp.compare(code, captured, elf.strip(reloc))
        need(len(code) == len(captured) and stats["relocation_qualified"], "alternate helper")
        print("alternate", variant, "parent", len(parent), "field", index, hex(addr), label(symbol),
              len(code), "raw", stats["raw_equal_bytes"], "outside differences 0")
        print("source", code.hex())
        print("target", captured.hex())
        records.append(dict(variant=variant, parent_length=len(parent), field=index, start=addr,
                            end=addr+len(captured), symbol=symbol, source_body_sha256=elf.sha(code),
                            target_body_sha256=elf.sha(captured), fields=elf.resolve(reloc, captured, addr),
                            **stats))
    return records


def reader(t, node, root, second, offset):
    if second:
        va, targets, builds = 0x2fefc20, SECOND_DEST, ("c", "d")
        start, site, end = 0x323a950, 0x323b900, 0x323cf32
        size, equal = 1842, 1700
        indices = (2, 3, 4, 8, 9, 10, 17, 18, 20, 29, 34, 35)
        misses = (8, 10)
    else:
        va, targets, builds = 0x1868330, DEST, ("a", "b")
        start, site, end = 0x1b258c0, 0x1b268d9, 0x1b27f5d
        size, equal = 1726, 1598
        indices = (2, 3, 4, 8, 9, 11, 16, 17, 19, 28, 31, 32)
        misses = (17, 19)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    need(start+t.fde_extent(start) == end, "caller extent")
    calls = [i.address for i in md.disasm(t.read(start, t.fde_extent(start)), start)
             if i.mnemonic == "call" and i.op_str == hex(va)]
    need(calls == [site], "caller")
    print("caller", hex(site), t.read(site-31, 36).hex(), hex(va))
    a, b = [read_build(root / name, "probe") for name in builds]
    sym = visitor(a)
    body, fields, path = a[sym]
    raw = t.read(va, t.fde_extent(va))
    need((body, fields) == b[sym][:2] and len(body) == len(raw) == size, "rebuild")
    placed = place(body, fields, va, targets)
    need(placed == raw, "placement")
    metrics = elf.bp.compare(body, raw, elf.strip(fields))
    need(metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == equal, "text")
    print(label(sym), len(raw), "raw", metrics["raw_equal_bytes"], "fields", len(fields),
          "outside equal", metrics["equal_non_relocation_bytes"], "placed", len(placed))
    print("source", body.hex())
    print("target", raw.hex())
    obj = frame(path, sym)
    dst = node.frame(va)
    need(obj == frame(b[sym][2], sym), "repeated unwind")
    for k in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        need(obj[k] == dst[k], k)
        print(k, obj[k].hex() if isinstance(obj[k], bytes) else obj[k])
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]))
    data(t, root/builds[0], fields, second)
    direct = {fields[i]["symbol"].removeprefix(".text."): targets[i] for i in indices}
    helpers = []
    for i in indices:
        child = fields[i]["symbol"].removeprefix(".text.")
        code, reloc, _ = a[child]
        need((code, reloc) == b[child][:2], "helper rebuild")
        addr = targets[i]
        captured = t.read(addr, t.fde_extent(addr))
        stats = {}
        if len(captured) == len(code):
            stats = elf.bp.compare(code, captured, elf.strip(reloc))
        need(bool(stats.get("relocation_qualified")) == (i not in misses), "helper")
        if stats.get("relocation_qualified"):
            elf.resolve(reloc, captured, addr)
            for field in reloc:
                name = field["symbol"].removeprefix(".text.")
                if name in direct:
                    need(int(field["resolved"], 16) == direct[name], "shared callee")
                    print("shared call", hex(addr), hex(field["offset"]), field["resolved"])
        print(hex(addr), label(child), len(code), len(captured), "outside differences",
              len(stats["non_relocation_difference_offsets"]) if stats else "unequal extents")
        print("source", code.hex())
        print("target", captured.hex())
        helpers.append(dict(start=addr, end=addr+len(captured), symbol=child,
                            source_length=len(code), source_body_sha256=elf.sha(code),
                            target_body_sha256=elf.sha(captured), fields=reloc, **stats))
    mask = {x for r in fields for x in range(r["offset"], r["offset"]+4)}
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        result = elf.bp.compare(body, bytes(bad), elf.strip(fields))
        need(result["relocation_qualified"] == (i in mask) and bad != placed, "mutation")
    for delta in (-1, 1):
        need(t.read(va+delta, len(raw)) != placed, "shift")
    print("placement rejected", len(raw)-len(mask), "outside and", len(mask), "inside fields, two shifts")
    row = dict(start=va, source_offset=offset, end=va+len(raw), symbol=sym, relocations=elf.resolve(fields, raw, va),
               source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw), **metrics)
    return body, row, helpers


def main(root, write):
    t, node = elf.Target(), uw.load_target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    first, one, h1 = reader(t, node, root, False, 0)
    second, two, h2 = reader(t, node, root, True, len(first))
    body = first + second
    short = read_build(root/"short", "probe")
    candidate = short[visitor(short)]
    need((len(candidate[0]), len(candidate[1])) == (1759, 38), "default import control")
    print("default import", len(candidate[0]), len(candidate[1]), elf.sha(candidate[0]))
    print("source", candidate[0].hex())
    result = dict(target="node115", sha256=elf.TARGET_SHA256, records=[one, two], helpers=h1+h2,
                  alternates=alternate_helpers(t, root))
    for name, blob in [("bodies.bin", body), ("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(blob)
        saved = (HERE/name).read_bytes()
        if name == "records.json":
            # Keep the raw first-run record. The two local builds must still match exactly.
            need(canonical(json.loads(saved)) == canonical(result), "records")
            print("archived records.json", elf.sha(saved), "replay matched modulo symbol IDs")
        else:
            need(saved == blob, name)
            print(name, elf.sha(blob))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
