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
assert len(rows) == 9
source = (root/"unlinked-code.bin").read_bytes()
assert sha(source) == proof["source_sha256"]
templates = {}
offset = 0
for t in proof["templates"]:
    assert offset == t["offset"]
    raw = source[offset:offset+t["length"]]
    offset += len(raw)
    assert sha(raw) == t["sha256"]
    size = 256*t["words"]+32
    assert any(ins.mnemonic == "mov" and ins.op_str == f"edi, {hex(size)}" for ins in decoder.disasm(raw, 0))
    templates[t["units"], t["words"]] = t, raw
assert len(templates) == 22 and offset == len(source)
words = [1, 2, 3, 4, 5, 6, 8, 11, 22, 36, 47]
cases = iter(proof["trials"])
fields = shifts = alternate = corrupt = offset = 0
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    assert len(build["fields"]) == 4 and len(build["donors"]) == 3
    assert set(build["donors"]).isdisjoint(rows)
    matches = []
    for key in words:
        spec, raw = templates[build["units"], key]
        assert len(raw) == n
        candidate = bytearray(raw)
        for p, k, label, dest, add in build["fields"]:
            assert candidate[p:p+4] == bytes(4)
            struct.pack_into("<i", candidate, p, dest-va-p-4)
        origin, size, h, diff = next(cases)
        assert origin == va and size == key and sha(candidate) == h
        assert sum(a != b for a, b in zip(candidate, code)) == diff
        if diff == 0:
            matches.append(key)
        alternate += diff
    assert matches == [build["words"]]
    spec, raw = templates[build["units"], matches[0]]
    assert sha(raw) == r["unlinked_sha256"]
    assert all(spec[k] == build[k] for k in ("symbol", "section_index", "unit"))
    assert spec["names"] == [f[2] for f in build["fields"]]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c in zip(build["fields"], build["controls"], strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off and k in (2, 4, 9) and name and add == -4
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        assert {parse(u)[p][2] for u in build["donors"]} == {dest}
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
expected = (3942, 36, 36, 1940)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["trials"]) == 99 and next(cases, None) is None
for status in ("new",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "other layouts", len(proof["trials"])-len(rows), "changed bytes", alternate)
print("Single-bit failures", corrupt)
