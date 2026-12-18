"""RR04 static object and call-edge replay for the margin initializer."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import lzma
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("node #115", u.SHA256)
root = Path(sys.argv[1])
by_size = defaultdict(list)
for va, row in t.fdes.items():
    by_size[row["end"] - va].append(va)

base, init, convert = 0x64fb8f0, 0x38dfb50, 0x3cc5bd0
imports = {0x64df508: "memcpy", 0x64df568: "memmove"}
got = {
    0x64df480: (0x6355830, "_rjem_malloc"), 0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df580: (0x635a790, "_rjem_rallocx"), 0x64df588: (0x635a7a0, "_rjem_realloc"),
    0x64df590: (0x63577f0, "_rjem_mallocx"), 0x64df498: (0x141e264, "12handle_error"),
    0x64df490: (0x141e251, "18handle_alloc_error"), 0x64df4c0: (0x1680cab, "16panic_in_cleanup"),
    0x64df830: (0x1680c10, "13unwrap_failed"), 0x64df730: (0x1680e60, "5panic"),
    0x64df570: (0x16817e0, "16slice_index_fail"),
}
calls = {
    0x3e08630: "5drift4sort", 0x3e3c720: "5drift4sort",
    0x3d7be90: "9from_iter", 0x3564290: "9bulk_push",
    0x370dff0: "12insert_entry", 0x3511390: "16insert_recursing",
    0x3db1bd0: "9from_iter", 0x38f0b50: "4drop", 0x38f1390: "Table$u3b",
    0x39077c0: "10dying_next", 0x43bd910: "21do_reserve_and_handle",
    0x43bd550: "11finish_grow", 0x3d9a120: "8dedup_by", 0x4565590: "9shrink_to",
    0x451fd30: "4drop", 0x4370370: "25insertion_sort_shift_left",
    0x63f0a50: "_Unwind_Resume", convert: "7convert", 0x387b360: "9from_iter",
}
relative = {}
dynamic = {}
with open(u.TARGET, "rb") as stream:
    elf = ELFFile(stream)
    dyn = elf.get_section_by_name(".dynsym")
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        a = r["r_offset"]
        if r["r_info_type"] == 8:
            relative[a] = r["r_addend"]
        if a in imports:
            assert r["r_info_type"] == 6 and not r["r_addend"]
            dynamic[a] = dyn.get_symbol(r["r_info_sym"]).name
assert dynamic == imports
assert relative[base] == init
for slot, (target, name) in sorted(got.items()):
    assert relative[slot] == target and target in t.fdes
    print("slot", hex(slot), hex(target), name)
for slot, name in sorted(dynamic.items()):
    print("import", hex(slot), name)


def read(sec, va, n):
    p = t._offset(sec, va)
    assert p + n - 1 == t._offset(sec, va + n - 1)
    return t.data[p:p+n]


def body(f):
    return t.body(f, t.fdes[f]["end"] - f)


def digest(b):
    return sha256(b).hexdigest()


def dest(f, k):
    return f + k + 4 + struct.unpack_from("<i", body(f), k)[0]


objects = {}
symbols = defaultdict(list)
for mode in ("single", "paired", "drivers"):
    for path in sorted((root / mode).glob("init.margin.*.rcgu.o")):
        cgu = int(path.name.split(".")[-3])
        o = u.Object(path.read_bytes())
        objects[mode, cgu] = o
        for i, (_, _, s, y, _) in enumerate(o.syms):
            if s and s < len(o.sh) and not y:
                symbols[mode, o.symbol(i)].append((o, s))


def refer(mode, o, i):
    _, _, s, y, _ = o.syms[i]
    assert not y
    if s:
        return o, s
    hit, = set(symbols[mode, o.symbol(i)])
    return hit


data = {}
stats = {}
links = defaultdict(set)


def record(mode, o, i, a):
    owner, s = refer(mode, o, i)
    b = owner.section(s)
    assert b
    if a in relative:
        assert len(b) == 24 and read(".data.rel.ro", a, 24) == b
        (k, (kind, j, off)), = owner.relocations(s).items()
        assert (k, kind) == (0, 1) and off >= 0
        path, sec = refer(mode, owner, j)
        n, line, col = struct.unpack_from("<QII", b, 8)
        raw = path.section(sec)[off:off+n]
        assert len(raw) == n and raw == read(".rodata", relative[a], n)
        print("location", hex(a), b.hex(), hex(relative[a]), raw.decode(), line, col, "path addend", off)
        data[relative[a]] = raw
    else:
        assert not owner.relocations(s) and b == read(".rodata", a, len(b))
        print("literal", hex(a), b.hex())
    data[a] = b


def edge(mode, o, s, k, f, j):
    kind, i, add = o.relocations(s)[k]
    a = dest(f, j)
    name = o.symbol(i)
    print("field", k, kind, add, j, body(f)[j:j+4].hex(), hex(a), name.split(".llvm.")[0])
    assert add == -4 or (f == init and k == 60 and add == 12)
    if kind == 9:
        if f == init and j == 177:
            assert all(x[0] == 0x8b and x[1] & 0xc7 == 5 for x in (body(f)[j-2:j], o.section(s)[k-2:k]))
        else:
            assert body(f)[j-2:j] == o.section(s)[k-2:k]
        assert name == imports[a] if a in imports else name.endswith(got[a][1])
    elif kind == 4:
        assert o.section(s)[k-1] == body(f)[j-1] == 0xe8
        assert calls[a] in name
        if a != 0x63f0a50:
            links[mode, a].add(refer(mode, o, i))
    else:
        assert kind == 2
        record(mode, o, i, a - add - 4)


def compare(mode, f):
    (o, s), = links[mode, f]
    b, raw = o.section(s), body(f)
    assert any(sec == s and not x and n == len(b) for names, sec, x, n in o.functions())
    assert len(b) == len(raw)
    assert f not in stats
    fields = sorted(o.relocations(s))
    mask = [(k, 4) for k in fields]
    assert all(0 < k <= len(b)-4 and b[k:k+4] == bytes(4) for k in fields)
    assert len({i for k in fields for i in range(k, k+4)}) == 4 * len(fields)
    assert u.same_code(b, mask, raw)
    assert not u.same_code(b, mask, bytes([raw[0] ^ 1]) + raw[1:])
    hits = [a for a in by_size[len(b)] if u.same_code(b, mask, body(a))]
    assert f in hits
    diffs = u.differences(o.frame(s, 0), t.frame(f))
    if f == 0x4565590:
        assert diffs == ["cfa"] and o.frame(s, 0)["cfa"] == t.frame(f)["cfa"] + bytes(4)
    else:
        assert not diffs
    stats[f] = len(b), sum(x == y for x, y in zip(b, raw)), len(b)-4*len(fields), len(fields)
    print("match", mode, s, hex(f), hex(t.fdes[f]["end"]), hex(t.frame(f)["fde"]),
          *stats[f], "candidates", len(hits), digest(b), digest(raw), diffs)
    for k in fields:
        edge(mode, o, s, k, f, k)


def negative(mode, f):
    (o, s), = links[mode, f]
    b, raw = o.section(s), body(f)
    print("reject", mode, s, hex(f), len(b), len(raw), digest(b), digest(raw))
    if len(b) == len(raw):
        assert (mode, f) == ("single", 0x3db1bd0)
        mask = [(k, 4) for k in o.relocations(s)]
        assert not u.same_code(b, mask, raw)
        print("unmasked differences", [j for j in range(len(b)) if b[j] != raw[j]
                                        and all(not k <= j < k+4 for k, _ in mask)])
    return o, s


def driver(slot, symbol):
    f = relative[slot]
    assert f == {0x64e9120: 0x36eac80, 0x64e93b0: 0x36fb630}[slot]
    name = symbol.split(".llvm.")[0]
    (hit,) = set(symbols["drivers", name])
    links["drivers", f].add(hit)
    print("sort direct vs GOT", hex(slot), hex(f), name)


for mode in ("single", "paired"):
    (o, cell), = [(o, s) for (m, _), o in objects.items() if m == mode
                  for s in range(len(o.sh)) if o.section_name(s).startswith(".data._ZN6margin8BUILTINS")]
    b = o.section(cell)
    assert len(b) == 8200 and b == read(".data", base, len(b))
    assert [x for x in relative if base <= x < base+len(b)] == [base]
    (at, (ty, i, off)), = o.relocations(cell).items()
    assert (at, ty, off) == (0, 1, 0)
    assert "9call_once" in o.symbol(i)
    links[mode, init].add(refer(mode, o, i))
    print("cell", mode, hex(base), len(b), digest(b), b[-8:].hex(), hex(init))
    o, s = negative(mode, init)
    fields = sorted(o.relocations(s))
    target = [60,67,177,342,448,459,1338,1384,1391,1397,1412,1430,1438,1444]
    for k, j in zip(fields, target, strict=True):
        edge(mode, o, s, k, init, j)
    assert (dest(init, 60), dest(init, 67)) == (0x458830, 0x458820)
    assert o.relocations(s)[60][1] == o.relocations(s)[67][1]
    assert data[0x458820] == struct.pack("<4Q", 0, 8, 0, 0)
    assert read(".rodata", 0x458828, 32) != data[0x458820]
    o, s = negative(mode, convert)
    for k, j in zip(sorted(o.relocations(s)), [47,106,157,208,227,282,290], strict=True):
        if j == 227:
            kind, i, add = o.relocations(s)[k]
            assert (kind, add, dest(convert, j)) == (4, -4, 0x64e9120)
            assert "14driftsort_main" in o.symbol(i) and body(convert)[225:227] == b"\xff\x15"
            driver(0x64e9120, o.symbol(i))
        else:
            edge(mode, o, s, k, convert, j)
    o, s = negative(mode, 0x387b360)
    for k, j in zip(sorted(o.relocations(s)), [23,78,190,255,300,321,340,382,390], strict=True):
        if j == 340:
            kind, i, add = o.relocations(s)[k]
            assert (kind, add, dest(0x387b360, j)) == (4, -4, 0x64e93b0)
            assert "14driftsort_main" in o.symbol(i) and body(0x387b360)[338:340] == b"\xff\x15"
            driver(0x64e93b0, o.symbol(i))
        elif j == 300:
            kind, i, add = o.relocations(s)[k]
            assert (kind, add, dest(0x387b360, j)) == (4, -4, 0x4370370)
            assert "25insertion_sort_shift_left" in o.symbol(i)
            other, sec = refer(mode, o, i)
            assert other.section(sec) == body(0x4370370) and not other.relocations(sec)
            print("second raw insertion sort", hex(0x4370370), o.symbol(i))
        else:
            edge(mode, o, s, k, 0x387b360, j)

for f in (0x370dff0, 0x3511390, 0x38f0b50, 0x38f1390, 0x39077c0,
          0x3d9a120, 0x4565590, 0x451fd30, 0x4370370):
    compare("single", f)
for f in (0x3db1bd0, 0x3564290, 0x3d7be90, 0x43bd910, 0x43bd550):
    compare("paired", f)
for f in (0x36eac80, 0x36fb630):
    compare("drivers", f)
    negative("drivers", dest(f, 159))
left, right = [next(iter(links["drivers", f])) for f in (0x36eac80, 0x36fb630)]
assert left != right and left[0].section(left[1]) == right[0].section(right[1])
assert (dest(0x36eac80, 159), dest(0x36fb630, 159)) == (0x3e08630, 0x3e3c720)
negative("paired", 0x38f1390)
negative("paired", 0x39077c0)
negative("single", 0x3db1bd0)

# Swapping the iterator edge preserves all non-field bytes.
o, s = next(iter(links["paired", 0x3db1bd0]))
wrong = bytearray(body(0x3db1bd0))
struct.pack_into("<i", wrong, 279, 0x2444fa0 - (0x3db1bd0 + 283))
assert u.same_code(o.section(s), [(k,4) for k in o.relocations(s)], wrong)
assert 0x3db1bd0 + 283 + struct.unpack_from("<i", wrong, 279)[0] != dest(0x3db1bd0, 279)
o, s = next(iter(links["single", 0x39077c0]))
assert u.same_code(o.section(s), [(k,4) for k in o.relocations(s)], body(0x2444fa0))
assert all(dest(0x3db1bd0, j) == 0x39077c0 for j in (279,423,536,583,663))
assert dest(0x38f0b50, 119) == 0x39077c0
print("rejected iterator twin 0x2444fa0, constant +8 and one bit per body")
assert sum(len(b) for b in data.values()) == len({a+i for a,b in data.items() for i in range(len(b))})
assert len(stats) == 16
print("totals", len(stats), *map(sum, zip(*stats.values())))
print("distinct constant, path and location starts", len(data), sum(map(len, data.values())))

# Replay just the initial stack stores. Offsets are relative to the first row.
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
row = data[0x458820]


def fill(raw, start, stack):
    ops = []
    for op in md.disasm(raw[52:160], start+52):
        ops.append(op)
        if op.mnemonic == "jne":
            break
    assert (ops[0].mnemonic, ops[0].op_str) == ("mov", "eax, 0x60")
    assert [(x.mnemonic, x.op_str.split(",")[0]) for x in ops[1:3]] == [
        ("movups", "xmm0"), ("movups", "xmm1")]
    assert all(x.reg_name(x.operands[1].mem.base) == "rip" for x in ops[1:3])
    assert ops[3].mnemonic == "nop"
    assert [(x.mnemonic, x.op_str) for x in ops[-3:]] == [
        ("sub", "rax, -0x80"), ("cmp", "rax, 0x2060"), ("jne", hex(start+80))]
    chunks = {}
    for x in ops[4:-3]:
        mem = x.operands[0].mem
        assert x.mnemonic == "movups" and x.operands[0].size == 16
        assert (x.reg_name(mem.base), x.reg_name(mem.index), mem.scale) == ("rsp", "rax", 1)
        src = x.reg_name(x.operands[1].reg)
        print("store", hex(x.address), x.bytes.hex(), x.op_str)
        for index in range(0x60, 0x2060, 128):
            at = mem.disp + index - stack
            assert at not in chunks
            chunks[at] = {"xmm0": row[16:], "xmm1": row[:16]}[src]
    assert sorted(chunks) == list(range(0, 8192, 16))
    return b"".join(chunks[k] for k in sorted(chunks))


assert fill(body(init), init, 0xc8) == row * 256
for mode in ("single", "paired"):
    (o, s), = links[mode, init]
    raw = o.section(s)
    stack = struct.unpack_from("<I", raw, 43)[0]
    assert raw[40:43] == b"\x48\x81\xec"
    assert fill(raw, 0, stack) == row * 256
print("initial rows", 256, digest(row * 256))

audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")
parts = {a: len(b) for a, b in data.items()}
parts.update({0x458820: 16, 0x458830: 16})
with lzma.open(audit, "rt") as stream:
    missing = {}
    for line in stream:
        start, n, kind, equal, owners = line.strip().split("\t")
        a = int(start, 16)
        if a in parts:
            assert parts.pop(a) == int(n)
            if int(n) != int(equal):
                missing[a] = int(n) - int(equal)
                print("audit gap", line.strip())
    assert not parts and missing == {0x458820: 16, 0x458830: 16}
