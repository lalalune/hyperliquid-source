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
assert len(rows) == 15
helper = 0x2aa40e0
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        pointers[int(addr, 16)] = int(value, 16)

arms = {int(k): row for k, row in proof["arms"].items()}
constructors = {int(k): row for k, row in proof["constructors"].items()}
assert len(constructors) == 28 and set(arms) == set(rows)-{helper}
assert proof["schedules"] == [0x2b2d640, 0x2b2d660]
pairs = {}
for va, (position, table, side, callback, out) in constructors.items():
    assert va not in rows and parse(va)[position] == (4, None, table)
    assert pointers[table+8] == proof["schedules"][side]
    assert all(pointers[table+j*8] in frames for j in range(7))
    assert pointers[table+24] == callback
    assert out == (pc(callback+1) if body(callback)[0] == 0xe9 and len(body(callback)) == 5 else callback)
    pairs.setdefault(out, {})[side] = va
assert len(pairs) == 14 and all(set(pair) == {0, 1} for pair in pairs.values())
assert len({r[-1] for r in arms.values()}) == 14
for v, p, first, q, second, x, left, right in arms.values():
    assert not {v, first, left, right}.intersection(rows)
    assert parse(v)[p] == (4, 4, first) and parse(v)[q] == (4, 4, second)
    assert parse(first)[x] == (4, 4, left)
    assert pairs[constructors[left][-1]] == {0: left, 1: right}
print("Dispatch pairs", len(pairs), "constructors", len(constructors))


def unlinked(record):
    copy = bytearray(body(record["start"]))
    for p, k, label, dst, add in record["builds"][0]["fields"]:
        copy[p:p+4] = bytes(4)
    assert sha(copy) == record["unlinked_sha256"]
    return copy


assert len({bytes(unlinked(r)) for r in rows.values()}) == 2
assert len(proof["templates"]) == 2
assert {r["sha256"] for r in proof["templates"]} == {r["unlinked_sha256"] for r in rows.values() if r["start"] != helper}
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n == (66 if va == helper else 227)
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    if va == helper:
        assert r["prior_sha256"] == "c660b86f48be8165a62c9279a3f49393fd6b442427071de0247545684b07313c"
        assert r["prior_sha256"] == r["unlinked_sha256"] and len(build["fields"]) == 3
        assert build["donors"] == sorted(a[2] for a in arms.values())
    else:
        assert len(build["fields"]) == 6 and build["donors"] == sorted(set(arms)-{va})
        assert build["fields"][3][3] == helper and "Notified" in build["fields"][3][2]
    raw = unlinked(r)
    for d in ([] if va == helper else sorted(set(constructors)-{arms[va][-1]})):
        start, pos, alt, h, count = next(others)
        assert start == va and d == alt and pos == 41
        alternate += control(code, pos, alt-va-pos-4, h, count)
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c in zip(build["fields"], build["controls"], strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off and k in (2, 4, 9) and name and add == -4
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if va == helper:
            assert {parse(u)[p+150][2] for u in build["donors"]} == {dest}
        elif p == 41:
            assert "4bind17" in name and dest == arms[va][-1]
        else:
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
expected = (3244, 87, 88, 731)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 378 and next(others, None) is None
for status in ("new", "upgrade"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
