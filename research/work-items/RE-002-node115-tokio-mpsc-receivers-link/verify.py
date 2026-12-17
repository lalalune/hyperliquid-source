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
assert len(rows) == 22
original = root.parent/"RE-012-node115-channels"
evidence = (original/"records.json").read_bytes()
legacy = (original/"rebuilt.hex").read_bytes()
assert sha(evidence) == "ca11a3292dcec5798421ae55f7a8473941e0bcab7ebaf97932d1de711b362ce8"
assert sha(legacy) == "ca9bca0f6fd8c6df187e048c0da81827439eec58f11f1886f18bc5c6bac7acf1"
prior = {r["start"]: r for r in json.loads(evidence)["records"]}
legacy_bytes = bytes.fromhex(legacy.decode())
references = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        references[int(addr, 16)] = int(value, 16)
for name, filename, i, j in (("block", b"mpsc/block.rs", 361, 36), ("list", b"mpsc/list.rs", 416, 45)):
    for t in proof["pools"][name]:
        off = references[t]
        size, line, col = struct.unpack_from("<QII", data, t-8192+8)
        assert data[off:off+size].endswith(filename) and (line, col) == (i, j)
for u, rank in ((0x2ccf750, 2), (0x581a2d0, 4)):
    assert u not in rows and proof["pools"]["block"][rank] in {d for w, k, d in parse(u).values()}
for d, callers in proof["operands"].items():
    assert len(callers) >= 2 and all(u not in rows and parse(u)[p][2] == int(d) for u, p in callers)

source = (root/"unlinked-code.bin").read_bytes()
assert sha(source) == proof["source_sha256"]
templates = {}
offset = 0
for t in proof["templates"]:
    assert offset == t["offset"]
    raw = source[offset:offset+t["length"]]
    offset += len(raw)
    assert sha(raw) == t["sha256"]
    assert any(i.mnemonic == "mov" and i.op_str == f"esi, {hex(t['block'])}" for i in decoder.disasm(raw, 0))
    templates[len(templates)] = t, raw
assert len(templates) == 30 and offset == len(source)
cases = iter(proof["trials"])
others = iter(proof["alternatives"])
fields = shifts = alternate = corrupt = offset = 0
length_misses = body_misses = changes = 0
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    units, rank = (1, 2) if va < 0x3000000 else (16, 4)
    matches = []
    for index, (spec, raw) in templates.items():
        if spec["units"] != units:
            continue
        candidate = bytearray(raw)
        expected = [proof["roles"]["deallocate"], proof["pools"]["list"][rank], proof["roles"]["panic"]]
        if len(spec["fields"]) == 4:
            expected.insert(1, proof["roles"]["copy"])
        assert [f[3] for f in spec["fields"]] == expected
        for p, k, label, dest, add in spec["fields"]:
            assert candidate[p:p+4] == bytes(4)
            struct.pack_into("<i", candidate, p, dest-va-p-4)
        origin, key, h, delta, diff = next(cases)
        assert origin == va and index == key and sha(candidate) == h
        assert delta == len(candidate)-n and sum(a != b for a, b in zip(candidate, code)) == diff
        if delta:
            length_misses += 1
        elif diff:
            body_misses += 1
            changes += diff
        else:
            matches.append(key)
    assert matches == [build["template"]]
    spec, raw = templates[matches[0]]
    assert sha(raw) == r["unlinked_sha256"]
    assert all(spec[k] == build[k] for k in ("symbol", "section_index", "unit", "fields"))
    if r["status"] == "upgrade":
        old = prior[va]
        pos = old["source_offset"]
        assert legacy_bytes[pos:pos+n] == raw and old["source_body_sha256"] == r["prior_sha256"] == sha(raw)
        assert [(f["offset"], f["kind"], f["addend"]) for f in old["relocations"]] == [
            (p, k, a) for p, k, _, d, a in build["fields"]]
        assert r["component"] == "transport" and r["id"] == f"node115-channels-{va:x}"
    for alt in proof["pools"]["list"]:
        if alt != proof["pools"]["list"][rank]:
            origin, d, h, count = next(others)
            assert origin == va and d == alt
            p = build["fields"][-2][0]
            alternate += control(code, p, alt-va-p-4, h, count)
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c in zip(build["fields"], build["controls"], strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off and k in (2, 4, 9) and name and add == -4
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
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
expected = (10125, 71, 74, 264)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["trials"]) == 330 and next(cases, None) is None
assert (length_misses, body_misses, changes) == (303, 5, 461)
assert len(proof["alternatives"]) == 88 and next(others, None) is None
print("Other lengths", length_misses, "other bodies", body_misses, "changed bytes", changes)
for status in ("new", "upgrade"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "other locations", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
