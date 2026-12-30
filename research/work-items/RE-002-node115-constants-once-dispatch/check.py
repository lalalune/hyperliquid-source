"""RE-002 #3909. Static replay from the repository root, no linked probe."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

sys.path.insert(0, "tools")
from elf_index import sections

if not __debug__:
    raise SystemExit("Assertions required")
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()


def sha(b):
    return hashlib.sha256(b).hexdigest()



assert sha(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #3909 node115", sha(image))
secs = {s["name"]: s for s in sections(image)}


def at(va, size, name=".text"):
    s = secs[name]
    delta = va - s["address"]
    assert 0 <= delta <= s["size"] - size
    pos = s["offset"] + delta
    return image[pos:pos + size]


fde = {int(a, 16): int(b, 16) for a, b, *_ in
       (line.split() for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:])}
rows = [w for w in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
        if 0x1772f80 <= w["start"] < 0x1778ad7]
assert len(rows) == len({w["start"] for w in rows}) == 40
for w in rows:
    assert w["raw_equal"] and fde[w["start"]] == w["end"]
    assert sha(at(w["start"], w["end"] - w["start"])) == w["target_body_sha256"]
print("catalogue raw equal", len(rows), "FDEs", sum(w["bytes"] for w in rows), "bytes")

obj = Path(sys.argv[1])
data = obj.read_bytes()
print("probe", sha(data))
parts = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in sections(data)}
dump = subprocess.check_output(["objdump", "-r", obj], text=True)
records = dict(re.findall(r"RELOCATION RECORDS FOR \[(.*?)\]:\nOFFSET[^\n]*\n(.*?)\n\n", dump, re.S))
force, = [r for k, r in records.items() if "dispatch5force" in k]
table, = re.findall(r"^0+23\s+R_X86_64_PC32\s+(\S+)-0x0+4$", force, re.M)
assert next(v for k, v in parts.items() if "dispatch5force" in k)[32:35] == bytes.fromhex("488d0d")
print(force, records[table], sep="\n")
methods = {int(off, 16): sym for off, sym in
           re.findall(r"^(\w+)\s+R_X86_64_64\s+(\S+)$", records[table], re.M)}
assert sorted(methods) == [24, 32] and "vtable.shim" in methods[24] and "call_once_force" in methods[32]
assert parts[methods[24]] == parts[methods[32]] and records[methods[24]] == records[methods[32]]
print(records[methods[32]])
assert [(int(a, 16), b, c) for a, b, c in
        re.findall(r"^(\w+)\s+R_X86_64_(\w+)\s+\S+-0x0+(\d+)$", records[methods[32]], re.M)] == [
            (86, "PC32", "4"), (92, "GOTPCREL", "4"), (98, "GOTPCREL", "4")]


def placed(body, va):
    # Prior #3909 placements, independent of the incoming table.
    result = bytearray(body)
    for off, dest in zip((86, 92, 98), (0x6411260, 0x64df830, 0x64dffd0)):
        struct.pack_into("<i", result, off, dest - va - off - 4)
    return result


# Test the assignments already present on main against the incoming edges.
expected = {}
for offset, token in [(24, "FnOnce::call_once shim"), (32, "Once::call_once_force")]:
    expected[offset], = [w["start"] for w in rows if token in w["label"]]
for va in expected.values():
    target = at(va, fde[va] - va)
    for off, sym in methods.items():
        body = parts[sym]
        assert len(body) == len(target) == 102 and placed(body, va) == target
        print(hex(va), hex(off), "raw", sum(a == b for a, b in zip(body, target)), "placed 102/102")
print("before: both permutations pass code comparison")

rela = secs[".rela.dyn"]
relative = {a: c for a, b, c in struct.iter_unpack("<QQq", at(rela["address"], rela["size"], ".rela.dyn"))
            if b == 8}


def rip(pc, opcode):
    ins = at(pc, len(opcode) + 4)
    assert ins.startswith(opcode)
    return pc + len(ins) + int.from_bytes(ins[-4:], "little", signed=True)


vt = rip(0x1568db6, b"\x48\x8d\x0d")
cell = relative[rip(0x1568d85, b"\x48\x8b\x1d")]
once = relative[rip(0x1568dce, b"\xff\x15")]
assert (vt, cell, once, relative[cell]) == (0x6411220, 0x64f06c0, 0x5c87d50, 0x17785f0)
assert at(cell + 80, 4, ".data") == b"\x03\0\0\0"
assert at(vt, 40, ".data.rel.ro") == parts[table] == struct.pack("<5Q", 0, 8, 8, 0, 0)
slots = {a - vt: v for a, v in relative.items() if vt <= a < vt + 40}
for addr in (0x64e0918, cell, 0x64df9f0, vt + 24, vt + 32):
    print("R_X86_64_RELATIVE", hex(addr), hex(relative[addr]))
call = at(0x5c87e44, 3)
assert at(once + 17, 8).hex() == "48894db0488955b8"
assert at(0x5c87e3c, 8).hex() == "488b7db8488b45b0"


def accepts(mapping, ins):
    return mapping == expected and ins[:2] == b"\xff\x50" and mapping.get(ins[2]) == expected[32]


assert accepts(slots, call)
print("after:", hex(vt), [(hex(k), hex(v)) for k, v in slots.items()],
      "dispatch", call.hex(), "->", hex(slots[call[2]]), "initial function", hex(relative[cell]))
assert not accepts({24: slots[32], 32: slots[24]}, call)
assert not accepts(slots, call[:2] + b"\x18")
assert not accepts({32: slots[32]}, call)
bad = bytearray(parts[methods[32]])
bad[32] ^= 1
assert placed(bad, slots[32]) != at(slots[32], 102)
print("rejected swapped methods, redirected call, missing shim, changed code bit")

for start, end in [(0x1568d80, 0x1568dd6), (once, 0x5c87d7a),
                   (0x5c87d88, 0x5c87daf), (0x5c87e28, 0x5c87e47), (slots[32], 0x1774c12)]:
    dis = subprocess.check_output(["objdump", "-d", "-Mintel", f"--start-address={start}",
                                   f"--stop-address={end}", node], text=True)
    for line in dis.splitlines():
        if "\t" in line:
            print(line.split(" <")[0].rstrip())
