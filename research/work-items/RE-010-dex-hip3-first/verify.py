"""Static #115 MainOrHip3 bin visitor comparisons and first-element paths."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
HIGH = runpy.run_path(str(ITEMS / "RE-010-dex-hip3-visitor/census.py"))
LOW = runpy.run_path(str(ITEMS / "RE-010-dex-hip3-low/census.py"))
sys.path[:0] = ["tools", str(ITEMS / "RE-010-dex-cap-tree")]
from tree import ELFFile, bp, digest, eh_frame_records, read, relas, require, unwind
from x86_115 import BINARY, HEAP_BASE, Image, Machine, Halt, RDI, RSI, RDX

MAX = (1 << 64) - 1
OUT, SEQ, DATA = HEAP_BASE + 8, HEAP_BASE + 1024, HEAP_BASE + 2048
GOT = {0x64df520: 0x1681da0, 0x64df6e8: 0x141e3a0, 0x64df6c8: 0x1689420, 0x64dfed0: 0x5c4f380}
# Parent call, empty, u8, custom error, display thunk, Limits table, method,
# variant name pair, variant table, overflow location, first success-only PC.
PATHS = {
    0x1865570: (0x1c3272c, 0x17fbb40, 0x2bc2e40, 0x18be120, 0x2d49fb0, 0x644bef8,
                0x2c7cff0, 0x641f2c0, 0x641ce90, 0x642e2b8, 0x1865637),
    0x48398b0: (0x4ae908c, 0x47d2d20, 0x549dea0, 0x4892290, 0x57a6f70, 0x64a8938,
                0x5616b10, 0x6499cc8, 0x64978f8, 0x649cef8, 0x4839946),
}


class Overflow(Exception):
    pass


def trace(image, va):
    site, empty, first, custom, display, table, _, desc, variant, loc, success = PATHS[va]
    m = Machine(image)
    m.step_limit = 160
    m.real = {first, empty, custom}
    mem = m.memory
    mem.statics.update(GOT)
    events = []
    result = struct.pack("<QQQ", 64, HEAP_BASE + 3072, 42)

    def panic(cpu):
        require(cpu.regs[RDI] == loc, "overflow location")
        raise Overflow

    def formatter(cpu):
        dst, fmt, args = (cpu.regs[r] for r in (RDI, RSI, RDX))
        a, f, b, g = struct.unpack("<4Q", mem.bytes_at(args, 32))
        require(g == display and not args & 7, "display arguments")
        if fmt == 0x44a7ff:
            require(f == GOT[0x64df6c8] and mem.read(a, 8) == 0 and
                    mem.bytes_at(b, 16) == struct.pack("<QQ", desc, variant), "length")
            events.append("empty")
        else:
            require(fmt == 0x44f07a and f == GOT[0x64dfed0] and mem.read(a, 1) == 1
                    and mem.read(b+8, 8) == table, "unexpected unsigned")
            events.append(mem.read(a+8, 8))
        mem.put_bytes(dst, result)

    m.slots = {GOT[0x64df520]: panic, GOT[0x64df6e8]: formatter}
    groups = {}
    def case(ptr, length, count, byte):
        events.clear()
        m.seen.clear()
        m.steps = 0
        mem.reset(4096)
        mem.put_bytes(SEQ, struct.pack("<3Q", ptr, DATA + length, count))
        mem.put_bytes(DATA, bytes((byte, 255-byte, 17, 34, 51, 68)))
        has = bool(ptr and length)
        overflow = has and count == MAX
        kind = "overflow" if overflow else "byte" if has else "empty"
        try:
            m.run(va, {RDI: OUT, RSI: SEQ})
        except Overflow:
            require(overflow and not events and mem.bytes_at(OUT, 40) == b"\xa5"*40, "panic")
        else:
            require(not overflow and events == [byte if has else "empty"], "wrong path")
            require(mem.read(OUT, 8) == (1 << 63)+1 and mem.read(OUT+8, 1) == 6
                    and mem.bytes_at(OUT+16, 24) == result, "error payload")
        require(mem.bytes_at(SEQ, 24) == struct.pack("<3Q", ptr+has, DATA+length,
                                                      count+int(has and not overflow)), "iterator")
        require(success not in m.seen and (first in m.seen) == (has and not overflow)
                and (empty in m.seen) == (not has) and (custom in m.seen) == (not overflow), "edge")
        require(mem.bytes_at(OUT-8, 8) == b"\xa5"*8 and mem.bytes_at(OUT+40, 976) == b"\xa5"*976,
                "output bounds")
        g = groups.setdefault(kind, dict(count=0, pcs=set()))
        g["count"] += 1
        g["pcs"].update(m.seen)

    for i in range(256):
        case(DATA, 1, 0, i)
        case(DATA, 6, MAX-1, i)
    for c in (0, MAX):
        case(DATA, 0, c, 42)
        case(0, 6, c, 42)
    case(DATA, 1, MAX, 0)
    case(DATA, 6, MAX, 255)
    for k, g in groups.items():
        g["pcs"] = sorted(g["pcs"])
        print(hex(va), k, g["count"], "cases", len(g["pcs"]), "instruction addresses")
    # Change the Limits result head, copy branch, error tag and unsigned-byte input separately.
    negative = []
    for pc, ptr, n in [(first+112, DATA, 0), (0x18655ea if va == 0x1865570 else success-5, DATA, 0),
                       (custom+127, DATA, 0), (custom+127, DATA, 1), (first+16, DATA, 0)]:
        original = image.blob[image.offset(pc)]
        m.cache.clear()
        m.patches = {pc: original ^ 1}
        try:
            case(ptr, 0 if n else 1, 0, 233)
        except (ValueError, Halt) as exc:
            negative.append([pc, original, str(exc)])
        else:
            raise ValueError(("accepted", hex(pc)))
    print("rejected", negative)
    return dict(groups=groups, negatives=negative)


def unsigned_arm(defs, names, elf, relative):
    # The two formatting paths take different integer Display symbols.
    # Check their actual object sections and both target GOT slots.
    u, integer, base = 0x5c4f380, 0x1689420, 0x945134
    o, s, _ = defs[names[u]]
    fields = {r["offset"]: (r, item) for r, item in HIGH["fields"](o, s)}
    r, table = fields[10]
    require(r["kind"] == 2 and table.data() == bytes(72), "table source")
    words = []
    for off, kind, add, symbol, _ in relas(o, table):
        require(off == 4*len(words) and kind == 2 and symbol == s.name, "switch field")
        words.append(u + add - off - base)
    raw = read(elf, base, 72, ".rodata")
    require(struct.pack("<18i", *words) == raw and base+words[1] == 0x5c4f537, "unsigned arm")
    require(raw[:4] != raw[4:8], "boolean swap")
    for i, v in ((10, base), (461, 0x64e0a98), (480, 0x44c06b), (491, 0x64df6f0)):
        r, _ = fields[i]
        require(r["kind"] == (2 if i in (10, 480) else 9) and r["addend"] == -4 and
                read(elf, u+i, 4, ".text") == struct.pack("<i", v-u-i-4), "arm placement")
    other = fields[461][0]["symbol"]
    a, b = defs[names[integer]], defs[other]
    require(other != names[integer] and "impy" in other and "impj" in names[integer] and
            a[0] is b[0] and a[2]["st_shndx"] == b[2]["st_shndx"] and
            a[2]["st_value"] == b[2]["st_value"] and a[2]["st_size"] == b[2]["st_size"] and
            relative[0x64e0a98] == relative[0x64df6c8] == integer, "integer alias")
    require(relative[0x64df6f0] == 0x1680500 and "5write" in fields[491][0]["symbol"], "write")
    r, item = fields[480]
    if item is None:
        _, item, y = defs[r["symbol"]]
        start = y["st_value"]
    else:
        start = r["symbol_offset"]
    fmt = item.data()[start:start+14]
    require(fmt == read(elf, 0x44c06b, 14, ".rodata") == b"\x09integer `\xc0\x01`\0", "integer format")
    # Complete the two placements on the integer body as well.
    o, s, _ = a
    (digits, pool), (pad, _) = HIGH["fields"](o, s)
    if pool is None:
        _, pool, y = defs[digits["symbol"]]
        start = y["st_value"]
    else:
        start = digits["symbol_offset"]
    pairs = "".join(f"{i:02}" for i in range(100)).encode()
    require(pool.data()[start:start+200] == read(elf, 0x46ea12, 200, ".rodata") == pairs, "digits")
    require(digits["offset"] == 20 and digits["kind"] == 2 and pad["offset"] == 255 and pad["kind"] == 9
            and "pad_integral" in pad["symbol"] and relative[0x64dfa00] == 0x167e9d0, "pad")
    for row, addr in ((digits, 0x46ea12), (pad, 0x64dfa00)):
        site = integer+row["offset"]
        require(row["addend"] == -4 and read(elf, site, 4, ".text") ==
                struct.pack("<i", addr-site-4), "integer placement")
    print("Unexpected switch", len(words), "unsigned", hex(base+words[1]), "integer alias", hex(integer))
    return dict(base=base, offsets=words, format=fmt.hex(), alias=other, digits_sha256=digest(pairs))


def compare_build(dest, probe, elf, frames, relative):
    va = probe["A"]
    site, empty, first, custom, display, table, method, desc, variant, loc, _ = PATHS[va]
    with contextlib.redirect_stdout(io.StringIO()):
        bodies, doc = probe["collect"](dest)
    require(doc == (probe["HERE"]/"census.json").read_text() and
            bodies == (probe["HERE"]/"bodies.bin").read_bytes(), "visitor replay")
    root = json.loads(doc)["records"][0]
    # Five preceding instructions construct the iterator from rsi/rdi with count zero.
    prefix = read(elf, site-39, 39, ".text")
    require(prefix.hex() == "4889b424b00400004889bc24b804000048c78424c004000000000000488db424b00400004889df",
            "caller setup")
    defs = {}
    for p in sorted((dest/"release/deps").glob("alt_state_decode_bin-*.rcgu.o.rcgu.o")):
        o = ELFFile(io.BytesIO(p.read_bytes()))
        for y in o.get_section_by_name(".symtab").iter_symbols():
            if y.name and isinstance(y["st_shndx"], int):
                defs[y.name] = o, o.get_section(y["st_shndx"]), y
    sites = {
        empty: {36: 0x64df6c8, 58: display, 70: 0x44a7ff, 80: custom},
        first: {39: table, 61: 0x64dfed0, 83: display, 95: 0x44f07a, 105: custom},
        custom: {31: 0x64df6e8, 50: 0x64df480, 73: 0x64df508, 150: 0x64df498},
        method: {14: 0x7d06ce}, display: {},
    }
    # Remaining Unexpected dispatch destinations and their immediate fields.
    u = 0x5c4f380
    sites.update({
        u: {10: 0x945134, 44: 0x64e0418, 63: 0x436ea5, 74: 0x64df6f0, 97: 0x945237,
            126: 0x94521b, 155: 0x94520c, 190: 0x64dfee8, 209: 0x431ecc, 220: 0x64df6f0,
            243: 0x45a068, 272: 0x9451fe, 309: 0x64e0bc8, 332: 0x94522a, 371: 0x64ec4e8,
            390: 0x430e03, 401: 0x64df6f0, 424: 0x9451e8, 461: 0x64e0a98, 480: 0x44c06b,
            491: 0x64df6f0, 550: 0x5c4f100, 569: 0x43e4a7, 580: 0x64df6f0, 603: 0x94520f,
            632: 0x9451de, 661: 0x458d38, 690: 0x9451f2},
        0x16896b0: {11: 0x459fd8, 25: 0x64df720, 32: 0x479247, 46: 0x64df720},
        0x1680500: {}, 0x168a370: {173: 0x64df720},
        0x1689590: {33: 0x46ea12, 256: 0x64dfa00},
        0x5c4f100: {15: 0x64df700},
        0x5c4f650: {40: 0x64e0a78, 59: 0x43b857, 68: 0x64df6f0, 98: 0x64e0a78,
                    110: 0x64c1f80, 117: 0x43b857, 131: 0x64df6f0, 164: 0x945245},
        0x5c4f000: {}, 0x5c4efe0: {}, 0x5c4f160: {9: 0x64c1f80, 15: 0x64df6f0},
        0x1689420: {20: 0x46ea12, 255: 0x64dfa00},
    })
    extra_slots = {0x64e0418: 0x16896b0, 0x64df6f0: 0x1680500, 0x64dfee8: 0x168a370,
                   0x64e0bc8: 0x1689590, 0x64ec4e8: 0x5c4f650}
    external = {0x64df720: (0x167fa70, "3pad"), 0x64dfa00: (0x167e9d0, "pad_integral"),
                0x64df700: (0x1689750, "Debug"), 0x64e0a78: (0x1688740, "Display")}
    literals = {0x436ea5: 14, 0x945237: 14, 0x94521b: 15, 0x94520c: 3, 0x431ecc: 16,
                0x45a068: 4, 0x9451fe: 14, 0x94522a: 13, 0x430e03: 21, 0x9451e8: 10,
                0x44c06b: 14, 0x43e4a7: 10, 0x94520f: 12, 0x9451de: 10, 0x458d38: 8,
                0x9451f2: 12, 0x459fd8: 4, 0x479247: 5, 0x46ea12: 200, 0x43b857: 2,
                0x945245: 2, 0x44a7ff: 31, 0x44f07a: 30, 0x7d06ce: 17}
    names = {}
    for a in (first, empty):
        i = probe["SITES"][a][0]
        r, = [f for f in root["relocations"] if f["offset"] == i]
        require(r["kind"] == 4 and r["addend"] == -4, "direct")
        names[a] = r["symbol"].removeprefix(".text.")
    require("Hip3Limits" in names[first] and "U8Deserializer" in names[first], "first type")
    data, records = {}, {}
    for a in sites:
        name = names[a]
        o, s, y = defs[name]
        src = s.data()
        tgt = read(elf, a, frames[a]["end"]-a, ".text")
        require(y["st_info"]["type"] == "STT_FUNC" and y["st_value"] == 0 and
                y["st_size"] == len(src) == len(tgt), ("extent", hex(a), len(src), len(tgt)))
        fields = list(HIGH["fields"](o, s))
        rows = [r for r, _ in fields]
        cmp = bp.compare(src, tgt, rows)
        require(cmp["relocation_qualified"], (hex(a), cmp))
        require(not bp.compare(src, HIGH["flipped"](tgt, 0), rows)["relocation_qualified"], "opcode")
        for j in range(len(rows)):
            require(not bp.compare(src, tgt, rows[:j]+rows[j+1:])["relocation_qualified"], "omission")
        print(hex(a), len(src), "raw", cmp["raw_equal_bytes"], "fixed", cmp["non_relocation_bytes"],
              "fields", len(rows))
        records[hex(a)] = dict(symbol=name, source=digest(src), target=digest(tgt), frame=frames[a],
                               relocations=rows, comparison=cmp, sites=sites.get(a),
                               unwind=unwind(elf, frames[a], name, o, s))
        placed = bytearray(src)
        remaining = sites[a].copy()
        for r, item in fields:
            i, key, k = r["offset"], r["symbol"], r["kind"]
            v = remaining.pop(i)
            require(r["addend"] == -4 and src[i:i+4] == bytes(4), "field")
            struct.pack_into("<i", placed, i, v-a-i-4)
            if v in (display, custom):
                require(k == (2 if v == display else 4) and
                        names.setdefault(v, key.removeprefix(".text.")) == key.removeprefix(".text."), "shared")
            elif v in (0x64df6c8, 0x64dfed0):
                require(k == 9 and "Display" in key, "formatter dispatch")
                names[GOT[v]] = key
            elif v in extra_slots or v == 0x5c4f100:
                direct = v == 0x5c4f100
                addr = v if direct else extra_slots[v]
                fn = key.removeprefix(".text.")
                require(k == (2 if direct else 9) and (direct or relative[v] == addr)
                        and names.setdefault(addr, fn) == fn, "formatter edge")
            elif v in external:
                addr, marker = external[v]
                require(k == 9 and relative[v] == addr and marker in key, "format runtime")
            elif v in (0x945134, 0x64e0a98):
                # Checked by unsigned_arm, including the two integer aliases.
                require(a == u, "unsigned dispatch")
            elif a == custom:
                token = {31: "format_inner", 50: "_rjem_malloc", 73: "memcpy", 150: "handle_error"}[i]
                require(k == 9 and token in key, "custom binding")
            else:
                require(k == 2, "data")
                if item is not None:
                    q, g, off = o, item, r["symbol_offset"]
                else:
                    q, g, symbol = defs[key]
                    off = symbol["st_value"]
                if v == table:
                    require(off == 0 and g.data() == read(elf, v, 32, ".data.rel.ro") ==
                            struct.pack("<4Q", 0, 0, 1, 0), "Expected table")
                    (at, kind, add, fn, _), = relas(q, g)
                    require((at, kind, add, relative[v+24]) == (24, 1, 0, method)
                            and "Hip3Limits" in fn and "Expected" in fn, "method")
                    names[method] = fn.removeprefix(".text.")
                    data[hex(v)] = [0, 0, 1, hex(method)]
                elif v == 0x64c1f80:
                    require(off == 0 and g.data() == read(elf, v, 48, ".data.rel.ro") ==
                            struct.pack("<6Q", 0, 16, 8, 0, 0, 0), "float Write table")
                    methods = {24: (0x5c4f000, "write_str"), 32: (0x5c4efe0, "write_char"),
                               40: (0x5c4f160, "write_fmt")}
                    for at, kind, add, fn, _ in relas(q, g):
                        addr, marker = methods.pop(at)
                        fn = fn.removeprefix(".text.")
                        require(kind == 1 and not add and relative[v+at] == addr and marker in fn
                                and names.setdefault(addr, fn) == fn, "float Write method")
                    require(not methods, "incomplete Write table")
                    data[hex(v)] = [0, 16, 8, *(hex(relative[v+i]) for i in (24, 32, 40))]
                else:
                    n = literals[v]
                    b = g.data()[off:off+n]
                    require(b == read(elf, v, n, ".rodata"), "payload")
                    data[hex(v)] = b.hex()
        require(not remaining and placed == tgt, "unmasked placement")
    other = 0x64a8938 if probe is LOW else 0x644bef8
    wrong = bytearray(read(elf, first, 125, ".text"))
    struct.pack_into("<i", wrong, 39, other-first-43)
    o, s, _ = defs[names[first]]
    require(bp.compare(s.data(), bytes(wrong), records[hex(first)]["relocations"])["relocation_qualified"]
            and other != table and relative[other+24] != method, "vtable swap")
    arm = unsigned_arm(defs, names, elf, relative)
    print("negative controls: entry mutations, omitted fields and swapped Limits table")
    return dict(records=records, data=data, extra_slots=extra_slots, external=external, caller=site, root_sha256=root["source_body_sha256"], arm=arm)


def format_checks(image):
    # Test callbacks independently of the format_inner stub. Values are
    # bounded by the zero extension in the two u8 error constructors.
    from x86_115 import RAX, RCX, R8, R9
    m = Machine(image)
    mem = m.memory
    m.step_limit = 100
    mem.statics.update({0x64e0a98: 0x1689420, 0x64df6f0: 0x1680500, 0x64dfa00: 0x167e9d0})
    digits = []
    numbers = []

    def write(cpu):
        a, b, fmt, args = (cpu.regs[r] for r in (RDI, RSI, RDX, RCX))
        require((a, b, fmt) == (1, 2, 0x44c06b) and mem.read(args+8, 8) == 0x1689420, "integer callback")
        numbers.append(mem.read(mem.read(args, 8), 8))
        cpu.regs[RAX] = 0

    def pad(cpu):
        require((cpu.regs[RDI], cpu.regs[RSI], cpu.regs[RCX]) == (OUT, 1, 0), "decimal sign")
        digits.append(mem.bytes_at(cpu.regs[R8], cpu.regs[R9]))
        cpu.regs[RAX] = 0

    m.slots = {0x1680500: write, 0x167e9d0: pad}
    for value in range(256):
        mem.reset(4096)
        mem.put_bytes(OUT, struct.pack("<QQ", 1, 2))
        mem.put_bytes(DATA, struct.pack("<QQ", 1, value))
        m.run(0x5c4f380, {RDI: DATA, RSI: OUT})
        require(numbers == [value], "unsigned input")
        mem.write(DATA, 8, numbers.pop())
        m.run(0x1689420, {RDI: DATA, RSI: OUT})
        require(len(digits) == value+1 and digits[-1] == str(value).encode(), "decimal")
    require(0x5c4f537 in m.seen and 0x5c4f397 not in m.seen, "unsigned dispatch")
    print("unsigned callbacks and decimal slices", len(digits), "through", digits[-1].decode())
    return dict(pcs=sorted(m.seen), decimal_sha256=digest(b"\n".join(digits)))


def main(low, high):
    raw = BINARY.read_bytes()
    require(digest(raw) == HIGH["SHA"], "node #115")
    print("node #115", digest(raw))
    elf = ELFFile(io.BytesIO(raw))
    frames = {r["start"]: r for r in eh_frame_records(raw)[1]}
    relative = {o: a for o, k, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    require(all(relative[v] == a for v, a in GOT.items()), "GOT")
    image = Image(raw)
    require(relative[0x64df480] == 0x6355830 and relative[0x64df498] == 0x141e264, "allocation")
    memcpy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_offset"] == 0x64df508]
    require(memcpy["r_info_type"] == 6 and
            elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy", "import")
    report = dict(target_sha256=digest(raw), got=GOT, callbacks=format_checks(image))
    unique = {}
    for probe, dest in ((LOW, low), (HIGH, high)):
        a = probe["A"]
        record = compare_build(dest, probe, elf, frames, relative)
        record["paths"] = trace(image, a)
        report[hex(a)] = record
        for address, r in record["records"].items():
            require(unique.setdefault(address, r)["source"] == r["source"], "shared body")
    require(len(unique) == 21, "distinct FDEs")
    print("unique helpers", len(unique), "raw", sum(r["comparison"]["raw_equal_bytes"] for r in unique.values()),
          "fixed", sum(r["comparison"]["non_relocation_bytes"] for r in unique.values()),
          "total", sum(r["frame"]["end"]-int(a, 16) for a, r in unique.items()))
    return json.dumps(report, sort_keys=True, separators=(",", ":"))+"\n"


if __name__ == "__main__":
    lo, hi = map(lambda s: Path(s).resolve(), sys.argv[1:3])
    if "--build" in sys.argv:
        LOW["build"](lo, HIGH["HARNESS"])
        HIGH["compile_probe"](hi)
    output = main(lo, hi)
    if "--write" in sys.argv:
        (HERE/"records.json").write_text(output)
    else:
        require(output == (HERE/"records.json").read_text(), "changed report")
