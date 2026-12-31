"""Run from repository root after make fde-index. No target execution."""
from hashlib import sha256
from pathlib import Path
import json
import platform
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
WAVE = HERE.parent / "RE-001-node115-first-party-debug-wave1-census"


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "lto=thin",
                        "-C", "save-temps", HERE / "probe.rs"], cwd=tmp, check=True)
        obj, = Path(tmp).glob("probe.probe*.rcgu.o")
        headers = subprocess.check_output(["objdump", "-h", obj], text=True)
        data = obj.read_bytes()

        def section(key):
            row, = (line.split() for line in headers.splitlines() if key in line)
            start = int(row[5], 16)
            return data[start:start + int(row[2], 16)]

        return section("probe..Discount"), section("$RF$T$u20$as$u20$core..fmt..Debug")


def code(va, size):
    return elf[va - 4096:va - 4096 + size]


def ref(va, extra=0):
    return va + 4 + extra + struct.unpack("<i", code(va, 4))[0]


def clear(body, offsets):
    out = bytearray(body)
    for i in offsets:
        out[i:i+4] = bytes(4)
    return out


def method(table):
    check(struct.unpack_from("<3Q", elf, table - 8192) == (0, 8, 8), "vtable layout")
    return relative[table + 24]


print("RE-001 #3913 python3 research/work-items/RE-001-node115-fees-discount-debug/replay.py", flush=True)
print(platform.system(), platform.machine(), platform.python_version(), flush=True)
for cmd in (["rustc", "+1.95.0", "-V"], ["objdump", "--version"]):
    print(subprocess.check_output(cmd, text=True).splitlines()[0], flush=True)
elf = Path("artifacts/node/115/hl-node").read_bytes()
print("node115", digest(elf), flush=True)
check(digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "ELF")
index = Path("work/index/node-115-fde.tsv").read_bytes()
check(digest(index) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "FDE index")
sizes = {int(r[0], 16): int(r[2]) for r in map(bytes.split, index.splitlines()[1:])}
relative = {a: t for a, kind, t in struct.iter_unpack("<QQq", elf[0x6be8:0x6be8+0x163cc8])
            if kind == 8}

# The two trait-object pairs are built before the field calls in the parent.
parent = 0x36ccc20
check(sizes[parent] == 590, "parent extent")
for start, end in [(0x36ccc34, 0x36ccc5c), (0x36cccb5, 0x36cccc9),
                   (0x36cccd9, 0x36cccf5), (0x36ccdbb, 0x36ccdd4), (0x36ccdf0, 0x36cce0c)]:
    print(hex(start), code(start, end-start).hex(), flush=True)
for off, name in [(0x36ccd01, b"ValidateCrossSupportAddArgs"),
                  (0x36ccdbe, b"max_stake_discount"), (0x36ccdf3, b"referrer_keep")]:
    addr = ref(off)
    check(elf[addr:addr+len(name)] == name and code(off+4, 5) == b"\xba"+struct.pack("<I", len(name)), name)
    print(hex(addr), name, flush=True)
tables = [ref(0x36cccbd), ref(0x36ccce9)]
base, helper = map(method, tables)
print("parent vtables", *map(hex, tables), "methods", hex(base), hex(helper), flush=True)
check(base == 0x3713980 and sizes[base] == 293, "Discount extent")

outer, inner = build()
check((outer, inner) == build(), "repeat compilation")
print("two f64 builds identical sections", len(outer), digest(outer), len(inner), digest(inner), flush=True)
check(len(inner) == 127 and len(outer) == 573, "probe extents")
# Match the compiler's &f64 formatter independent of all six displacements.
mask = (25, 37, 51, 89, 107, 123)
hits = sorted(a for a, n in sizes.items() if n == len(inner) and clear(code(a, n), mask) == inner)
print("normalized &f64 candidates", *map(hex, hits), flush=True)
check(len(hits) == 2 and helper in hits, "helper candidates")
other, = set(hits) - {helper}
for addr in hits:
    dests = [ref(addr+i, int(i == 51)) for i in mask]
    print(hex(addr), code(addr, 127).hex(), *map(hex, dests), flush=True)
    check(elf[dests[0]:dests[0]+16] == struct.pack("<QQ", *([2**63-1]*2)), "abs mask")
    check([struct.unpack_from("<d", elf, x)[0] for x in dests[1:3]] == [1e16, 1e-4], "cutoffs")

# Two independent &tuple callers have an extra three-byte dereference.
row = json.loads((WAVE / "windows.json").read_text())["windows"][294]
pos = row["body_offset"]
source = (WAVE / "bodies.bin").read_bytes()[pos:pos+293]
check(digest(source) == "491aaa617bd3b91e0e36fb05a7a5c95fc2d497e94de551c671b4dd4d6fa665d0", "archived body")
offsets = row["relocation_offsets"]
check(offsets == [35, 82, 110, 137, 203, 223, 248, 271], "relocation list")
for peer, title, expected in [(0x2772a90, b"Duration", other), (0x44db400, b"Float", helper)]:
    shape = bytearray(source)
    shape[40] = len(title)
    shape[16:21] = bytes.fromhex("488b074889442408")
    check(clear(code(peer, 296), [i+3 for i in offsets]) == shape, "peer instruction layout")
    refs = [ref(peer+i+3) for i in offsets]
    print(hex(peer), title, *map(hex, refs), flush=True)
    check(sizes[peer] == 296 and elf[refs[0]:refs[0]+len(title)] == title, "peer")
    check(refs[2] == refs[5] == expected, "peer calls")
    shared = refs[1], refs[3], refs[4], refs[6], refs[7]
    if peer == 0x2772a90:
        common = shared
    check(shared == common, "peer disagreement")
left, pretty, pad, comma, right = common
check((elf[left:left+1], elf[pretty:pretty+2], elf[comma:comma+2], elf[right:right+1])
      == (b"(", b"(\n", b",\n", b")"), "tuple punctuation")
check(struct.unpack_from("<3Q", elf, pad-8192) == (0, 24, 8) and pad+24 in relative, "pad")
names = [m.start() for m in re.compile(b"Discount").finditer(elf, 0x430400, 0xb9ea40)]
name, = [a for a in names if elf[a+8] == 0]
print("Discount occurrences", len(names), "zero-followed", hex(name), flush=True)
plan = [name, left, helper, pretty, pad, helper, comma, right]


def place(values):
    result = bytearray(source)
    for i, va in zip(offsets, values, strict=True):
        struct.pack_into("<i", result, i, va - base - i - 4)
    return result


target = code(base, 293)
result = place(plan)
for label, body in [("before", source), ("after", result), ("target", target)]:
    print(label, sum(x == y for x, y in zip(body, target, strict=True)), "/293", digest(body), flush=True)
check(result == target and clear(result, offsets) == source, "placement")
for i, va in zip(offsets, plan):
    print(hex(i), hex(va), result[i:i+4].hex(), flush=True)
for j in range(len(plan)):
    bad = plan.copy()
    bad[j] += 8
    check(place(bad) != target, "shifted reference")
for wrong in [a for a in names if a != name]:
    check(place([wrong] + plan[1:]) != target, "alternate name")
check(place([other if x == helper else x for x in plan]) != target, "sibling helper")
result[0] ^= 1
check(result != target, "opcode flip")
print("rejected 8 shifts,", len(names)-1, "alternate names, sibling helper pair, opcode flip", flush=True)
