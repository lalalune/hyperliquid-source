"""Compare Oracle binary-fallback sequence visitors with two #115 FDEs."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

HERE = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-007-risk-reference-oracle-bin/compare.py")
canonical, label = shared["canonical"], shared["label"]

FREE, COPY, OVERFLOW = 0x64df4a0, 0x64df508, 0x64df520
TIME = 0x459718
LENGTH = (0x641f050, 0x641ce90, 0x17fbb40)
SECOND_LENGTH = (0x6464630, 0x64624d0, 0x2f7fe90)
DEST = (
    *LENGTH, 0x2650b20, 0x2d4f710, TIME, 0x25d6720, *LENGTH, FREE,
    0x2d176e0, 0x27247f0, 0x2725cf0, 0x233fb40, 0x233fb40, 0x2342d20,
    0x1884820, 0x1884820, 0x1879a70, 0x2470760, FREE, 0x2470760, FREE,
    0x18a7b40, COPY, *((0x642e2b8, OVERFLOW) * 5),
    0x1884820, 0x1884820, 0x1879a70, 0x18843e0, 0x1886940, 0x18a7b40,
    0x64df4c0, FREE, 0x63f0a50,
)
SECOND_DEST = (
    *SECOND_LENGTH, 0x38097c0, 0x38dc7d0, TIME, 0x3670660, *SECOND_LENGTH, FREE,
    0x38b6fd0, 0x35ff890, 0x36029e0, 0x3b70520, 0x3b70520, 0x3b70f80,
    0x300bff0, 0x300bff0, 0x30012c0, 0x392cb90, FREE, FREE, 0x3906900,
    0x30302e0, COPY, *((0x6473f88, OVERFLOW) * 5),
    0x300bff0, 0x300bff0, 0x30012c0, 0x300bac0, 0x300de20, 0x30302e0,
    0x64df4c0, FREE, 0x63f0a50,
)
EXPECTED = b"struct Oracle with 9 elements"


def place(body, fields, va, targets, functions):
    linked = bytearray(body)
    symbols = {}
    aliases = {}
    for row, dest in zip(fields, targets, strict=True):
        i = row["offset"]
        need(row["width"] == 4 and row["addend"] == -4 and body[i:i+4] == bytes(4), "RELA")
        kind = 2 if dest in (*targets[:2], TIME, targets[26]) else 9 if dest in (
            FREE, OVERFLOW, COPY, 0x64df4c0) else 4
        name = row["symbol"].removeprefix(".text.")
        need(row["kind"] == kind and symbols.setdefault(name, dest) == dest, "binding")
        previous = aliases.setdefault(dest, name)
        if previous != name:
            need(dest == 0x2470760 and functions[previous][:2] == functions[name][:2], "folded tree")
            print("same object code and relocations", hex(dest), label(previous), label(name))
        struct.pack_into("<i", linked, i, dest - 4 - va - i)
    return bytes(linked)


def object_data(root, symbol, location):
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
                    raw = obj.get_section(sym["st_shndx"]).data()
                    pos = sym["st_value"]
                    if symbol == location:
                        # A .rodata.str1.1 section can hold several paths.
                        dest = raw[pos:raw.index(b"\0", pos)+1]
                    else:
                        dest = raw[pos:pos+len(EXPECTED)]
                return sec.data(), row["r_offset"], dest
    raise ValueError("missing object data")


def data(t, root, fields, second, path):
    if second:
        descriptor, formatter, _ = SECOND_LENGTH
        location, literal = 0x6473f88, 0x7953c0
        visitors = (0x38097c0, 0x38dc7d0, 0x3670660, 0x38b6fd0, 0x35ff890,
                    0x36029e0, 0x35ffc30, 0x3604580)
        tables = (0x646d4d0, 0x646c510, 0x6466fe0, 0x646ce70, 0x64657e0,
                  0x64668c0, 0x6466dc0, 0x64665e0)
    else:
        descriptor, formatter, _ = LENGTH
        location, literal = 0x642e2b8, 0x5caaf4
        visitors = (0x2650b20, 0x2d4f710, 0x25d6720, 0x2d176e0, 0x27247f0,
                    0x2725cf0, 0x2727370, 0x2728970)
        tables = (0x6434030, 0x644fa18, 0x6431ed0, 0x644fa38, 0x6438738,
                  0x6437c38, 0x6438758, 0x64390b8)
    loc_field = 26

    def read(va, size):
        return elf.rodata(t, va, size)

    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", read(sec["addr"], sec["size"])) if k == 8}
    for a, dest in [(descriptor, literal), (location, 0x4366e1), (FREE, 0x635de30),
                    (0x64df520, 0x1681da0), (0x64df4c0, 0x1680cab), (0x64dfed0, 0x5c4f380)]:
        need(ptr[a] == dest, "RELATIVE")
        print("RELATIVE", hex(a), hex(dest))
    desc, vt, loc = [object_data(root, fields[i]["symbol"], fields[loc_field]["symbol"]) for i in (0, 1, loc_field)]
    need(desc == (read(descriptor, 16), 0, EXPECTED)
         and read(literal, 29) == EXPECTED and desc[0] == struct.pack("<QQ", 0, 29), "Expected")
    need(vt[:2] == (read(formatter, 32), 24) and "Expected$GT$3fmt" in vt[2], "Expected fmt")
    need(loc[0] == struct.pack("<QQII", 0, len(loc[2])-1, 1096, 17) and loc[1] == 0
         and loc[2].endswith(b"serde_core-1.0.229/src/de/value.rs\0"), "object Location")
    need(read(location, 24) == struct.pack("<QQII", 0, 64, 1096, 17)
         and read(0x4366e1, 64).endswith(b"serde_core/src/de/value.rs"), "Location")
    print(EXPECTED, label(vt[2]), "value.rs:1096:17 object path bytes", len(loc[2])-1, "target", 64)
    need(read(formatter, 24) == struct.pack("<QQQ", 0, 16, 8)
         and ptr[formatter+24] == 0x5c4f180, "formatter")
    print("vtable", hex(formatter), 16, 8, hex(ptr[formatter+24]))
    with path.open("rb") as fd:
        obj = ELFFile(fd)
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(fields[5]["symbol"])
        start = sym["st_value"]
        value = obj.get_section(sym["st_shndx"]).data()[start:start+8]
        need(value == read(TIME, 8) == struct.pack("<d", 60.), "guard default")
        print("guard default", hex(TIME), value.hex())

    with elf.TARGET.open("rb") as fd:
        node = ELFFile(fd)
        rel, = [r for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] == COPY]
        name = node.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name
        need((rel["r_info_type"], name, rel["r_addend"]) == (6, "memcpy", 0)
             and fields[25]["symbol"] == name, "GLOB_DAT")
        print("GLOB_DAT", hex(COPY), name)

    texts = [b"a sequence", b"struct ErrDurGuard", b"struct ReferenceOracle",
             b"struct MidToSpotOracleEmaTracker"] + [b"a map or a sequence of tuples"] * 4
    for idx, (a, vt, text) in enumerate(zip(visitors, tables, texts, strict=True)):
        end = 39 if not idx else 43
        need(a+end+struct.unpack("<i", t.read(a+end-4, 4))[0] == vt, "visitor binding")
        need(read(vt, 24) == struct.pack("<QQQ", 0, 0, 1), "visitor layout")
        method = ptr[vt+24]
        raw = t.read(method, t.fde_extent(method))
        lit = method+18+struct.unpack_from("<i", raw, 14)[0]
        need(len(raw) == 25 and raw[18:23] == b"\xba"+struct.pack("<I", len(text))
             and read(lit, len(text)) == text, "expectation")
        print("visitor", hex(a), "table", hex(vt), hex(method), raw.hex(), hex(lit), text)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, callee in zip((SECOND_DEST if second else DEST)[14:17:2], visitors[-2:], strict=True):
        code = t.read(a, t.fde_extent(a))
        calls = [i.op_str for i in md.disasm(code, a) if i.mnemonic == "call" and i.op_str.startswith("0x")]
        need(calls == [hex(callee)], "seed call")
        print("next_element_seed", hex(a), "calls", calls)


def visitor(functions):
    sym, = [s for s in functions if "probe..Oracle$GT$..deserialize..__Visitor" in s
            and "9visit_seq17h" in s and any("8visit_u8" in r["symbol"] for r in functions[s][1])]
    return sym


def reader(t, node, root, second, offset):
    if second:
        va, targets, builds = 0x2fc9be0, SECOND_DEST, ("c", "d")
        start, site, end = 0x31d2240, 0x31d353e, 0x31d54df
        size, equal = 3028, 2869
        misses = (16, 23)
    else:
        va, targets, builds = 0x1842f80, DEST, ("a", "b")
        start, site, end = 0x1b2a7f0, 0x1b2bcce, 0x1b2dc0a
        size, equal = 2895, 2734
        misses = (16, 20)
    indices = (2, 3, 4, 6, 11, 12, 13, 14, 16, 17, 19, 20, 24, 39, 40)
    if second:
        indices += (23,)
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
    placed = place(body, fields, va, targets, a)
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
    data(t, root/builds[0], fields, second, path)
    direct = {fields[i]["symbol"].removeprefix(".text."): targets[i] for i in indices}
    if not second:
        direct[fields[22]["symbol"].removeprefix(".text.")] = targets[22]
    else:
        # The two EMA types have distinct symbols for identical compiled
        # iterator steps. Their callers resolve to the same target step.
        drop = fields[39]["symbol"].removeprefix(".text.")
        alias, = [r["symbol"].removeprefix(".text.") for r in a[drop][1]
                  if "dying_next" in r["symbol"]]
        primary = fields[23]["symbol"].removeprefix(".text.")
        need(a[alias][:2] == a[primary][:2] == b[alias][:2], "folded iterator")
        direct[alias] = targets[23]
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
    # Follow the seed calls, even where the parent seed has extra spills.
    pair = (0x35ffc30, 0x3604580) if second else (0x2727370, 0x2728970)
    for i, addr in zip((14, 16), pair, strict=True):
        seed = fields[i]["symbol"].removeprefix(".text.")
        child, = [r["symbol"].removeprefix(".text.") for r in a[seed][1]
                  if "8visit_u8" in r["symbol"]]
        code, reloc, _ = a[child]
        captured = t.read(addr, t.fde_extent(addr))
        need((code, reloc) == b[child][:2] and len(code) == len(captured), "seed child")
        stats = elf.bp.compare(code, captured, elf.strip(reloc))
        need(stats["relocation_qualified"], "seed visitor")
        print("seed child", hex(addr), label(child), len(code), stats["raw_equal_bytes"])
        print("source", code.hex())
        print("target", captured.hex())
        helpers.append(dict(start=addr, end=addr+len(captured), symbol=child, via=targets[i],
                            source_length=len(code), source_body_sha256=elf.sha(code),
                            target_body_sha256=elf.sha(captured),
                            fields=elf.resolve(reloc, captured, addr), **stats))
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
    short = read_build(root/"control", "probe")
    candidate = short[visitor(short)]
    need((len(candidate[0]), len(candidate[1])) == (2918, 45), "import limit 80 control")
    print("import limit 80", len(candidate[0]), len(candidate[1]), elf.sha(candidate[0]))
    print("source", candidate[0].hex())
    result = dict(target="node115", sha256=elf.TARGET_SHA256, records=[one, two], helpers=h1+h2)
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
