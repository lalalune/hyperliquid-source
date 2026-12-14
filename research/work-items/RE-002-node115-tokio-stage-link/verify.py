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
inputs = parser.parse_args().input_root
root = Path(__file__).resolve().parent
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
assert len(rows) == 28
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        pointers[int(addr, 16)] = int(value, 16)

evidence = proof["proof"]
helpers = {e["va"]: e for e in evidence["helpers"]}
assert len(helpers) == 285 and not set(helpers) & set(rows)
for va, h in helpers.items():
    assert sha(body(va)) == h["sha256"] and len(body(va)) == h["length"]
    code = bytearray(body(va))
    for pos, (width, kind, dst) in parse(va).items():
        if kind is None or not va <= dst < frames[va][0]:
            code[pos:pos+width] = bytes(width)
    assert sha(code) == h["normalized"]


def direct(v):
    return [d for size, kind, d in parse(v).values() if kind == 4 and d in frames and d != v]


def resolve(va):
    if frames[va][0] == va+5 and body(va)[0] == 0xe9:
        return pc(va+1)
    return va


for dst, pair in evidence["repeated"].items():
    for method in pair:
        assert len(body(method)) == 204 and direct(method)[:2] == [int(dst)]*2
seen = 0
for v, entries in evidence["callbacks"].items():
    va = int(v)
    for e in entries:
        seen += 1
        table = [pointers[e["table"]+i*8] for i in range(7)]
        assert table == e["methods"]
        assert resolve(table[4]) == e["join"] and resolve(table[5]) == e["abort"]
        assert va in direct(e["join"]) and direct(e["abort"]) == [e["drop"]]
        assert direct(resolve(e["drop"])) == [e["raw"], e["state"], e["trailer"]]
    candidates = evidence["options"][v]
    distances = [abs(va-b) for a, b, label in candidates]
    assert distances == sorted(distances) and distances.count(distances[0]) == 1
    raw, = {x["raw"] for x in entries}
    for a, b, kind in candidates:
        if kind == "paired":
            assert a == b and len(evidence["repeated"][str(a)]) == 2
            continue
        size = len(body(b))
        offset = {169: 111, 175: 117, 47: 15}[size]
        assert body(b)[offset] == 0xe9 and pc(b+offset+1) == a
        if kind == "shape":
            assert helpers[a]["normalized"] == helpers[raw]["normalized"]
        else:
            assert kind == "shared callees" and set(direct(a)) & set(direct(raw))
            assert set(helpers[a]["indirect"]) == set(helpers[raw]["indirect"])
assert seen == 54
tls = struct.unpack_from("<i", body(evidence["anchor"]), 3344)[0]
assert tls == -4400 == evidence["tls"]
print("Task tables", seen, "helper bodies", len(helpers), "context offset", tls)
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
    assert va == v["start"]
    candidates = evidence["options"][str(va)]
    calls = v["calls"]
    for x, y, label in candidates[1:]:
        start, a, b, h, count = next(others)
        trial = bytearray(code)
        assert start == va and a == x and b == y
        for p, dest in zip(calls, [a, b], strict=True):
            struct.pack_into("<i", trial, p, dest-va-p-4)
        assert sha(trial) == h and count == sum(u != w for u, w in zip(trial, code)) > 0
        alternate += count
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
        assert k in (2, 4, 9, 22) and name is None and add == ref["addend"] == -4
        if k == 22:
            opcode = {"4c8b2d": "49c7c5", "488b2d": "48c7c5", "4c8b25": "49c7c4"}[raw[p-3:p].hex()]
            trial[p-3:p] = bytes.fromhex(opcode)
            assert dest == tls
            value = dest
        else:
            assert decoded[p] == (4, 4 if k == 4 else None, dest)
            if p in calls:
                assert dest == candidates[0][calls.index(p)]
            else:
                assert va not in {v for v, q in support[p]}
                assert {pc(v+q) for v, q in support[p]} == {dest}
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
assert len(packed) == offset == corrupt == 11691
assert (fields, shifts, alternate) == (356, 369, 446)
assert len(proof["alternatives"]) == 64 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
