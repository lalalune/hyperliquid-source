"""Static RE-001 #3913 parent comparison. Run from repository root."""
import hashlib
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    sys.exit("refusing optimized Python: assertions required")

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARENT = 0x36ccc20
DIRECT, BORROWED, DISCOUNT, LIST = 0x1688450, 0x46dc810, 0x3713980, 0x3d81880
HEADER = struct.pack("<QQQQ", 0, 8, 8, 0)
FLAGS = "rustc +1.95.0 --edition=2021 -O -C lto=thin -C save-temps -C link-dead-code".split()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        subprocess.run([*FLAGS, HERE / "probe.rs"], check=True, cwd=tmp)
        obj, = Path(tmp).glob("probe.probe*.rcgu.o")
        data = obj.read_bytes()
        sections = {}
        for line in output("objdump", "-h", obj).splitlines():
            row = line.split()
            if row and row[0].isdigit():
                size, pos = int(row[2], 16), int(row[5], 16)
                sections[row[1]] = data[pos:pos + size]
        rels = {}
        for line in output("objdump", "-r", obj).splitlines():
            if line.startswith("RELOCATION RECORDS"):
                name = line.split("[")[1].split("]")[0]
                rels[name] = {}
            elif re.match(r"^[0-9a-f]{16} ", line):
                off, kind, value = line.split()
                symbol, _, minus = value.partition("-")
                rels[name][int(off, 16)] = (kind, symbol, -int(minus or "0", 16))
        # max_keep lives inside a merged constant section.
        for line in output("objdump", "-t", obj).splitlines():
            row = line.split()
            if len(row) == 6 and row[2:4] == ["O", ".rodata.cst8"]:
                pos = int(row[0], 16)
                sections[row[5]] = sections[row[3]][pos:pos + int(row[4], 16)]
        return sections, rels


def tables(method):
    return [slot - 24 for slot, dest in relative.items()
            if dest == method and 0x63f3c20 <= slot - 24 and slot + 8 <= 0x64df248
            and node[slot-24-8192:slot+8-8192] == HEADER
            and all(slot - i not in relative for i in (8, 16, 24))]


def nearest(options, anchor):
    ordered = sorted(options, key=lambda x: abs(x - anchor))
    if len(ordered) > 1:
        assert abs(ordered[0] - anchor) < abs(ordered[1] - anchor)
    return ordered[0]


def references(word):
    return [m.start() for m in re.compile(re.escape(word)).finditer(node, 0x430400, 0xb9ea40)]


def place(body, base, offsets, targets):
    result = bytearray(body)
    for off, dest in targets.items():
        kind, _, addend = offsets[off]
        assert kind in ("R_X86_64_PC32", "R_X86_64_GOTPCREL", "R_X86_64_PLT32")
        assert result[off:off+4] == bytes(4)
        struct.pack_into("<i", result, off, dest + addend - base - off)
    return result


def code(start):
    return node[start-4096:ends[start]-4096]


def compare(label, body):
    assert len(body) == len(target)
    print(label, sum(x == y for x, y in zip(body, target)), "/", len(target), sha(body), flush=True)


print("RE-001 #3913 python3", Path(__file__).relative_to(Path.cwd()), flush=True)
print(platform.system(), platform.machine(), platform.python_version(), flush=True)
print(output("rustc", "+1.95.0", "-V"), output("objdump", "--version").splitlines()[0], flush=True)
print(*FLAGS, "probe.rs", flush=True)
node = NODE.read_bytes()
assert sha(node) == SHA == json.loads(Path("work/index/node-115-fde.json").read_text())["binary_sha256"]
print("node115", SHA, "probe.rs", sha((HERE / "probe.rs").read_bytes()), flush=True)
ends = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, _, section, *_ = line.split("\t")
    if section == ".text":
        ends[int(start, 16)] = int(end, 16)
relative = {slot: dest for slot, kind, dest in struct.iter_unpack(
    "<QQq", node[0x6be8:0x6be8+0x163cc8]) if kind == 8}
sections, rels = build()
assert (sections, rels) == build()
print("two identical section and relocation maps", flush=True)
parent, = (k for k, v in sections.items() if "Debug" in k and len(v) == 590)
body = sections[parent]
ops = rels[parent]
assert len(ops) == 18
assert all(a == -4 and k == ("R_X86_64_GOTPCREL" if off == 267 else "R_X86_64_PC32")
           for off, (k, _, a) in ops.items())
assert "DebugStruct5field" in ops[267][1]
assert relative[0x64dfad0] == 0x167d950 and relative[0x6407988+24] == 0x1687260

discount_table, = tables(DISCOUNT)
list_table, = tables(LIST)
destinations = {260: 0x6407988, 267: 0x64dfad0, 537: 0x46e92e, 558: 0x46e84c}
assert node[0x46e92e:0x46e930] == b" }" and node[0x46e84c:0x46e84d] == b"}"
methods = {}
for off, method in [(68, LIST), (120, DIRECT), (157, DISCOUNT), (201, BORROWED)]:
    table = ops[off][1]
    assert sections[table] == HEADER
    kind, symbol, addend = rels[table][24]
    assert len(rels[table]) == 1 and kind == "R_X86_64_64" and addend == 0
    methods[method] = ".text." + symbol
    options = tables(method)
    destinations[off] = nearest(options, discount_table)
    print(hex(off), table, "+24", symbol, "=>", hex(method), "tables", *map(hex, options), flush=True)
assert "5floatdNtB7_5Debug3fmt" in methods[DIRECT] and "Discount" in methods[DISCOUNT]
for method in [LIST, DISCOUNT, BORROWED]:
    print(hex(method), "probe/target sizes", len(sections[methods[method]]), len(code(method)), flush=True)

# Re-encode the borrowed helper using its own relocations and known float anchors.
borrow = methods[BORROWED]
float_refs = {25: 0x450180, 37: 0x459298, 51: 0x459b50,
              89: 0x167c040, 107: 0x167bc20, 123: 0x167c360}
assert rels[borrow].keys() == float_refs.keys()
assert place(sections[borrow], BORROWED, rels[borrow], float_refs) == code(BORROWED)
print("borrowed 127/127", sha(code(BORROWED)), flush=True)
# Direct consumes [rdi], borrowed consumes [[rdi]]. Compare the remainder
# instruction-for-instruction, resolving all six displacements independently.
direct, borrowed = code(DIRECT), code(BORROWED)
assert direct[:7].hex() == "4889f0f20f1007"
assert borrowed[:10].hex() == "4889f0488b0ff20f1001"
cursor = 10
for off, dest in float_refs.items():
    assert direct[cursor-3:off-3] == borrowed[cursor:off]
    disp, = struct.unpack_from("<i", direct, off - 3)
    assert DIRECT + off - 3 + disp - rels[borrow][off][2] == dest
    cursor = off + 4
assert len(direct) == cursor - 3 == 124
print("direct", direct.hex(), "same six destinations", *map(hex, float_refs.values()), flush=True)

# Independently follow the list-loop LEA and GOT load.
loop = code(LIST)
assert loop[79:82] == bytes.fromhex("488d1d") and loop[94:97] == bytes.fromhex("488b2d")
element = LIST + 86 + struct.unpack_from("<i", loop, 82)[0]
entry = LIST + 101 + struct.unpack_from("<i", loop, 97)[0]
assert element in tables(BORROWED) and element != destinations[201]
assert relative[entry] == 0x167e150
print("list", hex(list_table), "element", hex(element), "entry GOT", hex(entry), loop[79:138].hex(), flush=True)

# Predict names from compiler strings. Exclude substrings of the other names.
words = {o: sections[s] for o, (_, s, _) in ops.items() if o not in destinations}
anchor, = references(words[225])
for off, word in words.items():
    embedded = set()
    for other in words.values():
        if word != other and word in other:
            embedded.update(pos + other.index(word) for pos in references(other))
    hits = references(word)
    candidates = [pos for pos in hits if pos not in embedded and
                  not node.startswith(b": ", pos + len(word))]
    destinations[off] = nearest(candidates, anchor)
    print(hex(off), word, "hits", len(hits), "eligible", len(candidates), flush=True)

# Compare only after all predictions. Baseline is the earlier ten placements.
assert destinations.keys() == ops.keys()
old = {68, 157, 225, 260, 267, 295, 318, 414, 537, 558}
before = place(body, PARENT, ops, {o: destinations[o] for o in old})
after = place(body, PARENT, ops, destinations)
target = code(PARENT)
compare("fresh", body)
compare("ten", before)
compare("eighteen", after)
compare("target", target)
assert sha(before) == "1de7a23830c692c60953009c7c446440ca5ab9b9b03b2896851ff01c97dea60a"
assert after == target
restored = after.copy()
for off in sorted(ops):
    dest = destinations[off]
    print("old" if off in old else "new", hex(off), ops[off][0], hex(dest), after[off:off+4].hex(), flush=True)
    restored[off:off+4] = bytes(4)
    assert place(body, PARENT, ops, destinations | {off: dest + 8}) != target
assert restored == body
for off, method in [(120, DIRECT), (201, BORROWED)]:
    alt, = set(tables(method)) - {destinations[off]}
    assert place(body, PARENT, ops, destinations | {off: alt}) != target
    print("rejected alternate", hex(off), hex(alt), flush=True)
flipped = after.copy()
flipped[0] ^= 1
assert flipped != target
print("reversible; 18 shifted destinations and opcode flip rejected", flush=True)
