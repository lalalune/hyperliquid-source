"""Check complete FDEs, disjoint predictions, instructions and corruptions."""
from hashlib import sha256
from functools import cache
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess


import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP


def sha(data):
    return sha256(data).hexdigest()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--packet", type=Path, default=Path(__file__).resolve().parent)
args = parser.parse_args()
root = args.packet
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
proof = json.loads((root/"linked-comparison.json").read_bytes())
packed = (root/"linked-code.bin").read_bytes()
assert sha(data) == proof["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(packed) == proof["code_sha256"]
print("Target", sha(data))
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


@cache
def parse(v):
    out = {}
    size = 0
    for ins in decoder.disasm(body(v), v):
        size += ins.size
        if (ins.mnemonic == "call" or ins.mnemonic.startswith("j")) and ins.operands[0].type == X86_OP_IMM:
            out[ins.address-v+ins.imm_offset] = (ins.imm_size, 4, ins.operands[0].imm)
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                out[ins.address-v+ins.disp_offset] = (ins.disp_size, None, ins.address+ins.size+op.mem.disp)
    assert size == len(body(v))
    return out


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
rows = {r["start"]: r for r in proof["records"]}
assert len(rows) == 10
fixed = proof["proof"]["constants"]
for key, donors in proof["proof"]["donors"].items():
    assert len(donors) >= 1 and all(u not in rows for u, p in donors)
    assert {parse(u)[p][2] for u, p in donors} == {fixed[key]}
rx = root.parent/"RE-002-node115-tokio-mpsc-receivers-link"
pop_lib = (rx/"linked-comparison.json").read_bytes()
assert sha(pop_lib) == "e4e31ccff7c8b26eb33013db279772d4ed4092a03df4d0e1e56b23636000d438"
for words in (3, 4, 8, 22, 47):
    key, block = "pop"+str(words), 256*words+32
    r, = [r for r in json.loads(pop_lib)["records"] if r["start"] == fixed[key]]
    assert r["builds"][0]["symbol"] == proof["proof"]["symbols"][key]
    assert r["sha256"] == sha(body(r["start"]))
    assert any(i.op_str == f"esi, {hex(block)}" for i in decoder.disasm(body(r["start"]), r["start"]))
def guard_matches(v, n):
    sites = parse(v)
    calls = [dest for p, (size, k, dest) in sites.items() if k == 4 and body(v)[p-1] == 0xe8]
    return calls == [fixed["pop"+n], fixed["pop"+n], fixed["drop"+n]] and sites.get(len(body(v))-4) == (
        4, None, fixed["cleanup"])


for size in ("8", "22", "47"):
    assert guard_matches(fixed["guard"+size], size)
misses = {int(v): item for v, item in proof["misses"].items()}
assert set(misses) == {0x2c8e400, 0x2c90380, 0x2c8e830}
assert set(misses).isdisjoint(rows)
source = (root/"guard-options.bin").read_bytes()
assert sha(source) == proof["options_sha256"]
wins = {}
position = 0
for t in proof["trials"]:
    va = t["start"]
    assert position == t["offset"]
    raw = source[position:position+len(body(va))]
    assert sha(raw) == t["sha256"]
    position += len(raw)
    linked = bytearray(raw)
    destinations = dict(fixed)
    if va in misses:
        _, u = misses[va]
        destinations["remote"] = parse(u)[250][2]
        destinations["payload"] = parse(u)[280][2]
    else:
        assert t["roles"] == rows[va]["builds"][0]["roles"]
    for field, key in zip(t["fields"], t["roles"], strict=True):
        p, k, name, dest, add = field
        if key.startswith("guard"):
            assert va != dest and guard_matches(dest, key[5:])
        assert dest == destinations[key] and add == -4 and name and linked[p:p+4] == bytes(4)
        struct.pack_into("<i", linked, p, dest-va-p-4)
    assert sha(linked) == t["linked_sha256"]
    assert sum(a != b for a, b in zip(linked, body(va))) == t["differences"]
    if linked == body(va):
        assert va not in wins
        wins[va] = t, raw
assert set(wins) == set(rows) and position == len(source)
assert sorted(t["differences"] for t in proof["trials"]) == [0]*10+[2]*3+[45]*3+[64]*2+[177, 185, 185]
for va in misses:
    differences = sorted(t["differences"] for t in proof["trials"] if t["start"] == va)
    assert differences == [2, 45]
    print("Unresolved", hex(va), "length", len(body(va)), "mismatches", differences)
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    item, raw = wins[va]
    assert item["symbol"] == build["symbol"] and item["fields"] == build["fields"]
    assert sha(raw) == r["unlinked_sha256"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, key in zip(build["fields"], build["controls"], build["roles"], strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off and k in (4, 9) and add == -4 and trial[p:p+4] == bytes(4)
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if key.startswith("pop"):
            origin, pos, alt, alt_sha, failures = next(others)
            assert origin == va and pos == p and alt == fixed["pop4" if key == "pop3" else "pop3"]
            alternate += control(code, p, alt-va-p-4, alt_sha, failures)
        value = dest-va-p-4
        struct.pack_into("<i", trial, p, value)
        fields += 1
        shifts += control(code, p, value+8, h, count)
    assert trial == code
    assert sum(a == b for a, b in zip(raw, code)) == r["before_raw_equal_bytes"]
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
        corrupt += 1
    print(r["status"], hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "fields", len(build["fields"]))
expected = (2596, 67, 68, 42)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 21 and next(others, None) is None
for status in ("new",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
