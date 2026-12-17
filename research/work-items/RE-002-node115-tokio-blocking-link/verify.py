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
tables = {x+8*i for x in proof['proof']['tables'] for i in range(7)}
aborts = []
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        if int(value, 16) == 0x2b172b0:
            aborts.append(int(addr, 16)-40)
        if int(addr, 16) in tables:
            pointers[int(addr, 16)] = int(value, 16)
assert set(pointers) == tables and len(pointers) == 14*7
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


def pc(at):
    return at+4+struct.unpack_from("<i", data, at-4096)[0]


def control(code, pos, value, h, count):
    trial = bytearray(code)
    struct.pack_into("<i", trial, pos, value)
    assert trial != code and sha(trial) == h and sum(a != b for a, b in zip(code, trial)) == count
    return count


assert sorted(aborts) == proof["proof"]["tables"]
for t in aborts:
    methods = [pointers[t+8*j] for j in range(7)]
    assert methods == proof["proof"]["methods"] and all(v in frames for v in methods)
    assert methods[5] == 0x2b172b0
tls = struct.unpack_from("<i", body(0x5cf9600), 3344)[0]
assert tls == proof["proof"]["offset"] == -4400
print("Task tables", len(aborts), "callbacks", len(pointers), "context TLS", tls)
groups = {n: {r["start"] for r in proof["records"] if r["length"] == n} for n in (510, 685)}
assert {len(x) for x in groups.values()} == {14} and len(proof["records"]) == 28
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    peers = groups[n]-{va}
    key, pool = (377, groups[685]) if n == 510 else (167, set(aborts))
    assert key == v["key"] and va == v["start"] and sorted(peers) == v["peers"]
    diff = pool-{pc(x+key) for x in peers}
    assert diff == {v["predicted"]} and pc(va+key) == v["predicted"]
    build, = r["builds"]
    clean = bytearray(code)
    for (p, k, _, dest, add), (off, h, count) in zip(build["fields"], build["controls"], strict=True):
        assert p == off and add == -4
        if k == 22:
            assert p == 14 and dest == tls and code[p-3:p+4].hex() == "49c7c7d0eeffff"
            clean[p-3:p] = bytes.fromhex("4c8b3d")
            value = tls
        else:
            assert k in (2, 4, 9) and pc(va+p) == dest
            if p != key:
                assert {pc(x+p) for x in peers} == {dest}
            value = dest-va-p-4
        clean[p:p+4] = bytes(4)
        fields += 1
        shifts += control(code, p, value+8, h, count)
    assert sha(clean) == r["prior_sha256"] == r["unlinked_sha256"]
    assert sum(a == b for a, b in zip(clean, code)) == r["before_raw_equal_bytes"]
    for destination in sorted(pool-diff):
        start, alt, h, count = next(others)
        assert start == va and alt == destination
        alternate += control(code, key, alt-va-key-4, h, count)
    for i in range(n):
        trial = bytearray(code)
        trial[i] ^= 1
        assert trial != body(va)
        corrupt += 1
    print(hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "predicted", hex(v["predicted"]))
assert len(packed) == offset == corrupt == 16730
assert (fields, shifts, alternate) == (616, 621, 713)
assert len(proof["alternatives"]) == 364 and next(others, None) is None
print("Raw unlinked", sum(r["before_raw_equal_bytes"] for r in proof["records"]), "linked", len(packed), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
