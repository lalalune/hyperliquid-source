"""Independent check of complete FDEs, disjoint vtable witnesses and controls."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess


def sha(data):
    return sha256(data).hexdigest()


root = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
proof = json.loads((root/"linked-comparison.json").read_bytes())
packed = (root/"linked-code.bin").read_bytes()
assert sha(data) == proof["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(packed) == proof["code_sha256"]
print("Target", sha(data))
tables = {x["vtable"]+8*i for x in proof["predictions"] for i in range(7)}
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        if int(addr, 16) in tables:
            pointers[int(addr, 16)] = int(value, 16)
assert set(pointers) == tables and len(pointers) == 51*7
frames = {}
pat = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as reader:
    for line in reader.stdout:
        match = pat.search(line)
        if match:
            offset, a, b = [int(x, 16) for x in match.groups()]
            frames[a] = (b, 0xca6ed8+offset)
    assert reader.wait() == 0


def body(va):
    return data[va-4096:frames[va][0]-4096]


def branch(at, op):
    assert data[at-4096] == (0xe9 if op == "jmp" else 0xe8)
    return at+5+struct.unpack_from("<i", data, at-4096+1)[0]


def pc(at):
    return at+4+struct.unpack_from("<i", data, at-4096)[0]


anchor = proof["proof"]["caller"]
assert sha(body(anchor)) == proof["proof"]["linked"]
shared = [pc(anchor+i) for i in (550, 557, 568)]
selected = {r["start"] for r in proof["records"]}
assert len(selected) == 51 and anchor not in selected
print("Vtable pointers", len(pointers), "anchor", hex(anchor), *map(hex, shared))
fields = shifts = alternate = corrupt = offset = 0
for r, v, alt in zip(proof["records"], proof["predictions"], proof["alternatives"], strict=True):
    va, end = r["start"], r["end"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == 58
    code = packed[offset:offset+58]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += len(code)
    methods = [pointers[v["vtable"]+8*i] for i in range(7)]
    assert methods == v["methods"] and methods[5] == va
    direct = []
    for expected, (index, start, h, dst, digest, calls) in zip((0, 4, 6), v["callbacks"], strict=True):
        assert index == expected and start == methods[index] and start not in selected and dst not in selected
        assert sha(body(start)) == h and sha(body(dst)) == digest
        if start != dst:
            assert len(body(start)) == 5 and branch(start, "jmp") == dst
        for site, op, target in calls:
            assert dst <= site < frames[dst][0] and branch(site, op) == target and target in frames
        direct.append({target for site, op, target in calls})
    common = set.intersection(*direct)
    tails = {target for site, op, target in v["callbacks"][-1][-1] if op == "jmp"}
    assert common == {v["predicted"], v["alternate"]} and common & tails == {v["predicted"]}
    build, = r["builds"]
    assert [x[3] for x in build["fields"]] == [v["predicted"], *shared]
    clean = bytearray(code)
    for (p, k, _, dest, add), (off, h, count) in zip(build["fields"], build["controls"], strict=True):
        assert p == off and k in (2, 4, 9) and add == -4 and pc(va+p) == dest
        clean[p:p+4] = bytes(4)
        trial = bytearray(code)
        struct.pack_into("<i", trial, p, dest+8-va-p-4)
        assert trial != code and sha(trial) == h and sum(a != b for a, b in zip(code, trial)) == count
        fields += 1
        shifts += count
    assert sha(clean) == r["prior_sha256"] == r["unlinked_sha256"]
    assert sum(a == b for a, b in zip(clean, code)) == r["before_raw_equal_bytes"]
    trial = bytearray(code)
    assert alt[:2] == [va, v["alternate"]]
    struct.pack_into("<i", trial, 22, v["alternate"]-va-26)
    assert trial != code and sha(trial) == alt[2] and sum(a != b for a, b in zip(trial, code)) == alt[3]
    alternate += alt[3]
    for i in range(len(code)):
        trial = bytearray(code)
        trial[i] ^= 1
        assert trial != body(va)
        corrupt += 1
    print(hex(va), hex(end), r["before_raw_equal_bytes"], "to", len(code), "predicted", hex(v["predicted"]))
assert len(packed) == offset == corrupt == 2958
assert (fields, shifts, alternate) == (204, 217, 202)
print("Raw unlinked", sum(r["before_raw_equal_bytes"] for r in proof["records"]), "linked", len(packed), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternative helpers", len(selected), "changed bytes", alternate)
print("Single-bit failures", corrupt)
