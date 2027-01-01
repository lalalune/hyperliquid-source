"""Compare SpotClearinghouse binary-fallback sequence visitors with two #115 FDEs."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

HERE = Path(__file__).resolve().parent
shared = runpy.run_path("research/work-items/RE-007-risk-reference-oracle-bin/compare.py")
canonical, label = shared["canonical"], shared["label"]

COPY, OVERFLOW = 0x64df508, 0x64df520
EXPECTED = b"struct SpotClearinghouse with 14 elements"
DEST = (
    0x641f370, 0x641ce90, 0x17fbb40, 0x2926770, 0x64df508, 0x2b64d50, 0x641f370, 0x641ce90,
    0x17fbb40, 0x189e820, 0x27278f0, 0x2724870, 0x27260f0, 0x641f370, 0x641ce90, 0x17fbb40,
    0x2470e10, 0x64df4a0, 0x64df4a0, 0x22fa010, 0x64df4a0, 0x27260f0, 0x641f370, 0x641ce90,
    0x17fbb40, 0x246f1d0, 0x24fef20, 0x64df4a0, 0x233f760, 0x2343030, 0x641f370, 0x641ce90,
    0x17fbb40, 0x23401a0, 0x2340ab0, 0x2342a70, 0x642e2b8, 0x64df520, 0x2340970, 0x1888160,
    0x246e3a0, 0x18ab380, 0x2472630, 0x64df4a0, 0x2343410, 0x233d250, 0x18a6950, 0x1879b50,
    0x64df508, 0x17fbf60, 0x64df508, 0x64df508, 0x642e2b8, 0x64df520, 0x641f370, 0x641ce90,
    0x17fbb40, 0x641f370, 0x641ce90, 0x17fbb40, 0x64459b0, 0x6445938, 0x64df520, 0x641f370,
    0x641ce90, 0x17fbb40, 0x642e2b8, 0x64df520, 0x642e2b8, 0x64df520, 0x642e2b8, 0x64df520,
    0x641f370, 0x641ce90, 0x17fbb40, 0x642e2b8, 0x64df520, 0x18a6950, 0x1879b50, 0x1888160,
    0x246e3a0, 0x18ab380, 0x18ab380, 0x64df4a0, 0x187ea90, 0x187d530, 0x187b8d0, 0x1881260,
    0x64df4c0, 0x22fa010, 0x64df4a0, 0x189e820, 0x63f0a50, 0x64df4c0, 0x64df4c0,
)
SECOND_DEST = (
    0x6464940, 0x64624d0, 0x2f7fe90, 0x3c43e70, 0x64df508, 0x47127a0, 0x6464940, 0x64624d0,
    0x2f7fe90, 0x30266a0, 0x35ff4e0, 0x36021a0, 0x35feb60, 0x6464940, 0x64624d0, 0x2f7fe90,
    0x64df4a0, 0x390e190, 0x64df4a0, 0x3d82250, 0x64df4a0, 0x35feb60, 0x6464940, 0x64624d0,
    0x2f7fe90, 0x392fcf0, 0x4590ef0, 0x64df4a0, 0x3b70710, 0x3b6c0a0, 0x6464940, 0x64624d0,
    0x2f7fe90, 0x3b6e720, 0x3b70da0, 0x3b700d0, 0x6473f88, 0x64df520, 0x3b6fd60, 0x300f8d0,
    0x3935f50, 0x3033a30, 0x392d960, 0x64df4a0, 0x3b6e4a0, 0x3b6dfe0, 0x302ee00, 0x3001390,
    0x64df508, 0x2f802b0, 0x64df508, 0x64df508, 0x6473f88, 0x64df520, 0x6464940, 0x64624d0,
    0x2f7fe90, 0x6464940, 0x64624d0, 0x2f7fe90, 0x647a820, 0x647a910, 0x64df520, 0x6464940,
    0x64624d0, 0x2f7fe90, 0x6473f88, 0x64df520, 0x6473f88, 0x64df520, 0x6473f88, 0x64df520,
    0x6464940, 0x64624d0, 0x2f7fe90, 0x6473f88, 0x64df520, 0x302ee00, 0x3001390, 0x300f8d0,
    0x3935f50, 0x3033a30, 0x3033a30, 0x64df4a0, 0x3006360, 0x3004f20, 0x3008ab0, 0x64df4c0,
    0x3003370, 0x3d82250, 0x64df4a0, 0x30266a0, 0x63f0a50, 0x64df4c0, 0x64df4c0,
)

def place(body, fields, va, targets):
    linked = bytearray(body)
    symbols = {}
    for row, dest in zip(fields, targets, strict=True):
        i = row["offset"]
        need(row["width"] == 4 and row["addend"] == -4 and body[i:i+4] == bytes(4), "RELA")
        kind = 2 if dest in (*targets[:2], targets[36], targets[60], targets[61]) else 9 if dest in (
            COPY, OVERFLOW, 0x64df4c0, 0x64df4a0) else 4
        name = row["symbol"].removeprefix(".text.")
        need(row["kind"] == kind and symbols.setdefault(name, dest) == dest, "binding")
        struct.pack_into("<i", linked, i, dest - 4 - va - i)
    need(len(symbols) == len(set(targets)) == 40, "symbol cardinality")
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
    targets = SECOND_DEST if second else DEST
    descriptor, formatter, location = targets[0], targets[1], targets[36]
    literal = 0x796322 if second else 0x5cba85
    loc_field = 36

    def read(va, size):
        return elf.rodata(t, va, size)

    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", read(sec["addr"], sec["size"])) if k == 8}
    for a, dest in [(descriptor, literal), (location, 0x4366e1),
                    (0x64df520, 0x1681da0), (0x64df4c0, 0x1680cab), (0x64dfed0, 0x5c4f380), (0x64df4a0, 0x635de30)]:
        need(ptr[a] == dest, "RELATIVE")
        print("RELATIVE", hex(a), hex(dest))
    desc, vt, loc = [object_data(root, fields[i]["symbol"], fields[loc_field]["symbol"]) for i in (0, 1, loc_field)]
    need(desc == (read(descriptor, 16), 0, EXPECTED)
         and read(literal, len(EXPECTED)) == EXPECTED and desc[0] == struct.pack("<QQ", 0, len(EXPECTED)), "Expected")
    need(vt[:2] == (read(formatter, 32), 24) and ("Expected$GT$3fmt" in vt[2] or "Expected3fmt" in vt[2]), "Expected fmt")
    need(loc[0] == struct.pack("<QQII", 0, len(loc[2])-1, 1096, 17) and loc[1] == 0
         and loc[2].endswith(b"serde_core-1.0.229/src/de/value.rs\0"), "object Location")
    need(read(location, 24) == struct.pack("<QQII", 0, 64, 1096, 17)
         and read(0x4366e1, 64).endswith(b"serde_core/src/de/value.rs"), "Location")
    print(EXPECTED, label(vt[2]), "value.rs:1096:17 object path bytes", len(loc[2])-1, "target", 64)
    for i, line, column in ((60, 2489, 9), (61, 169, 43)):
        symbol = fields[i]["symbol"]
        record, off, filename = object_data(root, symbol, symbol)
        suffix = b"hashbrown-0.15.2/src/raw/mod.rs"
        need(off == 0 and filename.endswith(suffix+b"\0") and
             record == struct.pack("<QQII", 0, len(filename)-1, line, column), "object table Location")
        need(ptr[targets[i]] == 0x43b901 and read(0x43b901, 69).endswith(suffix) and
             read(targets[i], 24) == struct.pack("<QQII", 0, 69, line, column), "table Location")
        print(hex(targets[i]), "hashbrown raw/mod.rs", line, column, len(filename)-1, 69)
    need(fields[16 if second else 17]["symbol"] == "_rjem_sdallocx", "allocator")
    need(read(formatter, 24) == struct.pack("<QQQ", 0, 16, 8)
         and ptr[formatter+24] == 0x5c4f180, "formatter")
    print("vtable", hex(formatter), 16, 8, hex(ptr[formatter+24]))
    with elf.TARGET.open("rb") as fd:
        node = ELFFile(fd)
        rel, = [r for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] == COPY]
        name = node.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name
        need((rel["r_info_type"], name, rel["r_addend"]) == (6, "memcpy", 0)
             and fields[4]["symbol"] == name, "GLOB_DAT")
        print("GLOB_DAT", hex(COPY), name)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    map_text = b"a map or a sequence of tuples"
    texts = (b"struct SpotMeta", b"a sequenced map", map_text, map_text, map_text, map_text,
             b"option", b"a sequence", map_text, b"struct BucketCounter", b"option",
             map_text, b"tuple struct PortfolioMarginReturns", b"struct SettledOutcomeHistory")
    order = (3, 5, 10, 11, 12, 21, 28, 29, 33, 34, 35, 38, 44, 45)
    for index, (i, text) in enumerate(zip(order, texts, strict=True)):
        a = targets[i]
        if index >= 6:
            call, = [j for j in md.disasm(t.read(a, t.fde_extent(a)), a)
                     if j.mnemonic == "call" and j.op_str.startswith("0x")]
            a = call.operands[0].imm
        lea, = [j for j in md.disasm(t.read(a, t.fde_extent(a)), a)
                if j.mnemonic == "lea" and "rip" in j.op_str and j.address+j.size+j.disp+24 in ptr]
        vt = lea.address+lea.size+lea.disp
        need(read(vt, 24) == struct.pack("<QQQ", 0, 0, 1), "visitor layout")
        method = ptr[vt+24]
        raw = t.read(method, t.fde_extent(method))
        lit = method+18+struct.unpack_from("<i", raw, 14)[0]
        need(len(raw) == 25 and raw[18:23] == b"\xba"+struct.pack("<I", len(text))
             and read(lit, len(text)) == text, "expectation")
        print("field", index, hex(targets[i]), hex(a), hex(vt), hex(method), raw.hex(), hex(lit), text)


def visitor(functions):
    sym, = [s for s in functions if "spot_evm..SpotClearinghouse$GT$..deserialize..__Visitor" in s
            and "9visit_seq17h" in s and any("17next_element_seed" in r["symbol"] for r in functions[s][1])]
    return sym


def objects(root):
    # ThinLTO may emit more than one internal copy. Use the parent object for
    # local symbols, and require unambiguous definitions for external calls.
    units = {}
    for path in sorted(root.glob("probe.probe.*.rcgu.o")):
        for name, (code, fields) in elf.functions(path.read_bytes()).items():
            units.setdefault(name, []).append((code, fields, path))
    sym = visitor({name: copies[0] for name, copies in units.items()})
    parent, = units[sym]
    selected = {sym: parent}
    for field in parent[1]:
        name = field["symbol"].removeprefix(".text.")
        copies = units.get(name, [])
        if not copies:
            continue
        local = [c for c in copies if c[2] == parent[2]]
        choices = local or copies
        need(all(c[:2] == choices[0][:2] for c in choices), "ambiguous " + name)
        selected[name] = choices[0]
    return selected


def reader(t, node, root, second, offset):
    if second:
        va, targets, builds = 0x2ff0360, SECOND_DEST, ("c", "d")
        start, site, end = 0x31b5450, 0x31b5b64, 0x31b9838
    else:
        va, targets, builds = 0x18689f0, DEST, ("a", "b")
        start, site, end = 0x197a6c0, 0x197add4, 0x197ea63
    size, equal = (4587, 4244) if second else (4459, 4116)
    indices = (2, 3, 5, 9, 10, 11, 12, 17 if second else 16, 19, 25, 26, 28, 29, 33, 34, 35,
               38, 39, 40, 41, 42, 44, 45, 46, 47, 49, 84, 85, 86, 88 if second else 87)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    need(start+t.fde_extent(start) == end, "caller extent")
    calls = [i.address for i in md.disasm(t.read(start, t.fde_extent(start)), start)
             if i.mnemonic == "call" and i.op_str == hex(va)]
    need(calls == [site], "caller")
    print("caller", hex(site), t.read(site-31, 36).hex(), hex(va))
    a, b = [objects(root / name) for name in builds]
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
    data(t, root/builds[0], fields, second, path)
    direct = {fields[i]["symbol"].removeprefix(".text."): targets[i] for i in indices}
    misses = {9, 17, 19} if second else {9, 16, 19, 46, 47}
    helpers = []
    for i in indices:
        child = fields[i]["symbol"].removeprefix(".text.")
        code, reloc, _ = a[child]
        need((code, reloc) == b[child][:2], "helper rebuild")
        addr = targets[i]
        captured = t.read(addr, t.fde_extent(addr))
        stats = {}
        for field in reloc:
            if field["kind"] == 22:
                need(i == 49, "unexpected TLS")
                field["relaxation"] = "gottpoff-ie-le"
        if len(captured) == len(code):
            stats = elf.bp.compare(code, captured, elf.strip(reloc))

        need(bool(stats.get("relocation_qualified")) == (i not in misses), "helper")
        if stats.get("relocation_qualified"):
            for field in reloc:
                if field["kind"] == 22:
                    field["tls_offset"], = struct.unpack_from("<i", captured, field["offset"])
                    need((field["offset"], field["tls_offset"]) == (19, -1104), "TLS")
                    print("Default TLS", hex(addr), field["relaxation"], field["tls_offset"])
                else:
                    elf.resolve([field], captured, addr)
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
    for i in range(len(targets)):
        bad_targets = list(targets)
        bad_targets[i] += 1
        try:
            wrong = place(body, fields, va, bad_targets)
        except ValueError:
            continue
        need(wrong != raw, "wrong binding")
    print("rejected", len(targets), "one-byte destination changes")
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
