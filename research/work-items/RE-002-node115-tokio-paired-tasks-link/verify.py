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
parser.add_argument("--input-root", type=Path, default=Path("."))
parser.add_argument("--packet", type=Path, default=Path(__file__).resolve().parent)
args = parser.parse_args()
inputs = args.input_root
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
assert len(rows) == 15
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        pointers[int(addr, 16)] = int(value, 16)

evidence = proof["proof"]
slots = evidence["slots"]
assert [pc(0x5ce1f50+p) for p in (105, 122)] == [pc(0x5cf78f0+p) for p in (27, 44)] == slots
assert [pointers[s] for s in slots] == evidence["methods"] == [0x5ce8da0, 0x5ce86d0]
arms = {}
for v, p, a, x, left, q, b, y, right in evidence["arms"]:
    assert parse(v)[p] == (4, 4, a) and parse(v)[q] == (4, 4, b)
    assert parse(a)[x] == (4, 4, left)
    if y is None:
        assert right == b
    else:
        assert parse(b)[y] == (4, 4, right)
    arms[left], arms[right] = right, left
assert len(arms) == 28
assert evidence['schedules'] == [0x2b2d660, 0x2b2d640]
for group, method in zip(evidence["tables"], evidence["schedules"], strict=True):
    assert len(group) == 14
    for t in group:
        assert pointers[t+8] == method and all(pointers[t+8*j] in frames for j in range(7))
print("Dispatch callers", len(arms)//2, "task tables", 28, "Arc slots", *map(hex, slots))


def output(table):
    start = pointers[table+24]
    return pc(start+1) if len(body(start)) == 5 and body(start)[0] == 0xe9 else start


def helper(record):
    u = record["start"]
    code = bytearray(body(u))
    assert sha(code) == record["sha256"]
    for off, (width, kind, d) in parse(u).items():
        if kind is None or d < u or d >= frames[u][0]:
            code[off:off+width] = bytes(width)
    assert sha(code) == record["shape"]
    for key in ("calls", "loads", "indirect"):
        for off, dest in record[key]:
            assert pc(u+off) == dest and parse(u)[off][2] == dest
    return code


files = {}
for name, expected in proof["pins"].items():
    path = Path("research/work-items")/name
    blob = (inputs/path).read_bytes()
    assert sha(blob) == expected
    files[str(path)] = json.loads(blob) if name.endswith(".json") else blob

fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"] and arms[va] == v["peer"]
    index, = [i for i, entries in enumerate(evidence["families"]) if va in entries]
    pool = set(evidence["tables"][index])
    used = set()
    for u, p, dst in v["used"]:
        assert u != va and parse(u)[p] == (4, None, dst)
        used.add(dst)
    assert len(used) == len(pool)-1 and used < pool and pool-used == {v["table"]}
    off, table = v["paired"]
    assert pc(v["peer"]+off) == table and output(table) == output(v["table"]) == v["common"]
    a, b = v["original"], v["predicted"]
    assert pc(v["peer"]+v["site"]) == a["start"]
    assert helper(a) == helper(b) and a["calls"] == b["calls"] and a["loads"] == b["loads"]
    changes = [(u, w) for u, w in zip(a["indirect"], b["indirect"], strict=True) if u != w]
    ((p, src), (q, dst)), = changes
    assert p == q and {src, dst} == set(slots)
    assert pc(va+v["key"]) == v["table"] and pc(end-18) == b["start"]
    tests = [(v["key"], d) for _, _, d in v["used"]]+[(n-18, a["start"])]
    for p, destination in tests:
        start, pos, alt, h, count = next(others)
        assert start == va and destination == alt and pos == p
        alternate += control(code, p, alt-va-p-4, h, count)
    support = dict(v["support"])
    build, = r["builds"]
    src, rel = build["source"], build["relocations"]
    raw = files[src["path"]][src["offset"]:src["offset"]+n]
    refs = files[rel["path"]]
    for token in rel["pointer"]:
        refs = refs[token]
    assert sha(raw) == r["unlinked_sha256"] == src["body_sha256"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, ref in zip(build["fields"], build["controls"], refs, strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off == ref["offset"] and k == ref.get("kind", ref.get("type"))
        assert k in (2, 4, 9) and name is None and add == ref["addend"] == -4
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if p not in (v["key"], n-18):
            assert va not in {u for u, q in support[p]}
            assert {pc(u+q) for u, q in support[p]} == {dest}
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
    print(r["status"], hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "fields", len(refs))
expected = (6068, 147, 149, 403)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 210 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
