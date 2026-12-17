"""RE-012 #3921. Relink two pre-existing Rust poll windows in memory."""
import csv
import hashlib
import json
import platform
import struct
import subprocess
from pathlib import Path

if not __debug__:
    raise SystemExit("Refusing Python -O: validation requires assertions")

parent = Path(__file__).resolve().parent.parent
node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 Linux x86-64 node #115", digest)
print("Python", platform.python_version(), subprocess.check_output(
    ["objdump", "--version"], text=True).splitlines()[0])
source = (parent / "linked-code.bin").read_bytes()
data = (parent / "linked-comparison.json").read_bytes()
assert hashlib.sha256(data).hexdigest() == "189873bafdaf6ab2bcb4ef97d1b4e54858af0e43ba33ee816da0542f50ba472b"
comparison = json.loads(data)
assert hashlib.sha256(source).hexdigest() == comparison["linked_code_sha256"]
records = {r["start"]: r for r in comparison["records"]}
with open("work/index/node-115-fde.tsv") as f:
    ends = {int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}

# #115 .rela.dyn, .data.rel.ro and .text have fixed file mappings.
relative = {slot: value for slot, kind, value in struct.iter_unpack(
    "<QQq", elf[0x6be8:0x6be8 + 0x163cc8]) if kind == 8}


def instructions(start, sites):
    """Decode from FDE start, keeping only the reviewed instruction sites."""
    output = subprocess.check_output([
        "objdump", "-d", "-Mintel", "-w", f"--start-address={start:#x}",
        f"--stop-address={ends[start]:#x}", node], text=True)
    found = set()
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) < 3:
            continue
        va = int(fields[0].strip().rstrip(":"), 16)
        if va in sites:
            print(line.split(" <")[0].strip())
            found.add(va)
    assert found == set(sites)


# Exclude both compared bodies entirely from the xref search.
inner = 0x2978cd0
outer = 0x297e5d0
scan = bytearray(elf[0x1418300:0x1418300 + 0x4fd7700])
for start in (inner, outer):
    scan[start - 0x1419300:ends[start] - 0x1419300] = bytes(ends[start] - start)


def caller(callee):
    # Search direct calls in .text, requiring both incoming sites in one FDE.
    pos = 0
    hits = []
    while (pos := scan.find(b"\xe8", pos, len(scan) - 4)) >= 0:
        va = pos + 0x1419300
        if va + 5 + struct.unpack_from("<i", scan, pos + 1)[0] == callee:
            hits.append(va)
        pos += 1
    assert len(hits) == 2
    start, = [a for a, b in ends.items() if a <= hits[0] and hits[1] < b]
    instructions(start, hits)
    return start


def compare(start, offset, kind, symbol):
    r = records[start]
    assert ends[start] == r["end"] == start + r["bytes"]
    assert r["relocations"] == [dict(offset=offset, kind=kind, width=4, addend=-4)]
    i = r["source_offset"]
    body = source[i:i + r["bytes"]]
    assert hashlib.sha256(body).hexdigest() == r["source_body_sha256"]
    assert body[offset:offset + 4] == bytes(4)

    def link(addr):
        disp = struct.pack("<i", addr - 4 - (start + offset))
        return body[:offset] + disp + body[offset + 4:]

    # Try every sibling with the same pre-placement Rust body hash.
    siblings = {a for a, other in records.items()
                if other["prior_source_body_sha256"] == records[inner]["prior_source_body_sha256"]}
    alternatives = [slot - 24 for slot, target in relative.items() if target in siblings]
    linked = link(symbol)
    native = elf[start - 0x1000:ends[start] - 0x1000]
    assert hashlib.sha256(native).hexdigest() == r["target_body_sha256"]
    before = sum(x == y for x, y in zip(body, native, strict=True))
    print(f"{start:#x}..{ends[start]:#x} kind={kind} +{offset:#x} S={symbol:#x}",
          f"00000000->{linked[offset:offset+4].hex()} native={native[offset:offset+4].hex()}")
    assert before == r["raw_equal_after"] < len(body)
    assert linked == native
    if start == outer:
        assert len(alternatives) == len(siblings) == 6
        assert [addr for addr in alternatives if link(addr) == native] == [symbol]
        print("vtable candidates", [hex(v) for v in alternatives], "5 alternatives rejected")
    assert link(symbol + 8) != native
    assert bytes([linked[0] ^ 1]) + linked[1:] != native
    print(f"raw {before}/{len(body)} -> {len(body)}/{len(body)} masks=0",
          "shift+8 and bit flip rejected", hashlib.sha256(linked).hexdigest())


# From the PR lead back through two independent pairs of calls.
instructions(0x297b760, [0x297b777, 0x297b77b, 0x297b77f, 0x297b794,
                         0x297b798, 0x297b7a3, 0x297b7b3, 0x297b7c4, 0x297b7d6])
assert relative[0x64e6a68] == 0x446af70 and relative[0x64e5090] == 0x2f18a60
instructions(0x446af70, [0x446af81, 0x446af84, 0x446aff5, 0x446b007, 0x446b00b])
helper = caller(caller(0x297b760))

# Given the selected inner poll, find its unique 56-byte future vtable.
table, = [slot - 24 for slot, target in relative.items()
          if target == inner and 0x63f3c20 <= slot - 24 and slot + 8 <= 0x64df248
          and struct.unpack_from("<QQ", elf, slot - 16 - 0x2000) == (56, 8)
          and relative.get(slot - 24) in ends]
print(f"inner poll={inner:#x} vtable={table:#x} drop={relative[table]:#x}")
# Bind the outer poll independently via request name, arm and vtable.
name = 0x643a9e0 + 16 * 3
assert elf[relative[name]:relative[name]+4] == b"meta"
assert struct.unpack_from("<Q", elf, name + 8 - 0x2000)[0] == 4
arm = 0x600060 + struct.unpack_from("<i", elf, 0x600060 + 3 * 4)[0]
assert arm == 0x297611a
instructions(0x29738e0, [0x2973988, arm, 0x2976141, 0x2976150, 0x2976161, 0x2973f3e])
assert relative[0x6443270 + 24] == outer
compare(inner, 113, 4, helper)
compare(outer, 134, 2, table)
