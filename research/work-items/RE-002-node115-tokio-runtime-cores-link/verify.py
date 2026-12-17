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
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_FS


def sha(data):
    return sha256(data).hexdigest()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--input-root", type=Path, default=Path("."))
parser.add_argument("--packet", type=Path, default=Path(__file__).resolve().parent)
parser.add_argument("--registry", type=Path, required=True)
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
            if op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS and ins.disp_size == 4:
                out[ins.address-v+ins.disp_offset] = (4, 23, op.mem.disp)
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                out[ins.address-v+ins.disp_offset] = (ins.disp_size, None, ins.address+ins.size+op.mem.disp)
    assert size == len(body(v))
    return out


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
rows = {r["start"]: r for r in proof["records"]}
files = {}
for name, expected in proof["pins"].items():
    blob = (inputs/name).read_bytes()
    assert sha(blob) == expected
    files[name] = json.loads(blob) if name.endswith(".json") else blob
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
ledger = args.registry.read_bytes()
assert sha(ledger) == proof["registry_sha256"]
old = {r["start"]: r for r in json.loads(ledger)["windows"] if r["target"] == "node115"}

sd, panic, unwind = 0x64df4a0, 0x64df4c0, 0x63f0a50
arc_a, arc_b = 0x64dfdc8, 0x64dfdb8
assert [dynamic[q] for q in (sd, panic, arc_a, arc_b)] == [0x635de30, 0x1680cab, 0x5ce8da0, 0x5ce86d0]
assert [dynamic[q] for q in range(0x64e17e0, 0x64e1808, 8)] == [0x5ce8b70, 0x5ce84d0, 0x5ce4c40, 0x5ce9190, 0x5ce8560]
external = {0x15deec0: [0x5cf3fe0, 0x64e17e0, 0x64e17e8, 0x64e17e8, panic,
                        0x64e17e0, 0x15defd0, unwind, panic]}
for u, g, h in [(0x15df3c0, 0x15df220, 0x15e0140), (0x2abda90, 0x2abcb20, 0x2ac0fb0)]:
    external[u] = [0x64e17f0, 0x64c65e0, 0x5ce1f50, arc_a, arc_b, h, panic, g, unwind, panic]
    assert [parse(g)[p][2] for p in (14, 22, 65, 90, 109, 117, 123)] == [
        0x64c65e0, 0x5ce1f50, arc_a, arc_b, h, unwind, panic]
    assert [parse(h)[p][2] for p in (29, 44)] == [arc_a, arc_b]
prior_fields = {0x2abda90: [9, 20, 28, 71, 96, 123, 142, 148]}
for u, helper in [(0x15dfca0, 0x15cb360), (0x243a180, 0x2b41b50), (0x26b56d0, 0x2b41b50), (0x29f2270, 0x2b41b50)]:
    assert parse(helper)[25][2] == sd
    external[u] = [0x64e17f8, sd, 0x64dfe78, 0x64e1800, sd, helper, unwind]
    if u != 0x15dfca0:
        prior_fields[u] = [58, 80, 90, 119, 160, 183]
assert [parse(0x2abfd20)[p][2] for p in (58, 80, 90, 119, 160, 193, 201)] == [
    0x64e17f8, sd, 0x64dfe78, 0x64e1800, sd, sd, unwind]
for u, q, v in [(0x15e0a30, 0x152ff10, 0x15dfca0), (0x243ab00, 0x24fca30, 0x243a180),
                (0x26eae20, 0x24fca30, 0x26b56d0), (0x29f48d0, 0x24fca30, 0x29f2270),
                (0x2ac6f60, 0x24fca30, 0x2abfd20)]:
    external[u] = [q, sd, v, sd, sd, v, sd, unwind, panic]
    if u not in (0x15e0a30, 0x26eae20):
        prior_fields[u] = [40, 69, 101, 125, 133, 139]
assert set(external) == set(rows)


def section(src, n):
    code = files[src["path"]][src["offset"]:src["offset"]+n]
    assert sha(code) == src["body_sha256"]
    return code


def lookup(info):
    obj = files[info["path"]]
    for item in info["pointer"]:
        obj = obj[item]
    return obj


offset = shifts = count = changed = linked = unlinked = 0
for va, r in rows.items():
    row = old[va]
    n = r["length"]
    assert r["id"] == row["id"] and r["offset"] == offset
    assert (va+n, r["fde"]) == frames[va] and r["end"] == row["end"] == va+n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"] == row["target_body_sha256"]
    prior = section(row["source"], n)
    assert sha(prior) == r["prior_sha256"]
    build, = r["builds"]
    raw = section(build["source"], n)
    assert sha(raw) == r["unlinked_sha256"]
    trial = bytearray(raw)
    relocs = lookup(build["relocations"])
    pending = {x["offset"] for x in lookup(row["relocations"])}
    original = bytearray(raw)
    placed = []
    for ref, field, c, dst in zip(relocs, build["fields"], build["controls"], external[va], strict=True):
        p, k, _, dest, a = field
        off, h, total = c
        assert (ref["offset"], ref["kind"], ref["addend"]) == (p, k, a)
        assert p == off and dst == dest and a == -4 and raw[p:p+4] == bytes(4)
        assert parse(va)[p] == (4, 4 if k == 4 else None, dst)
        value = dst-va-p+a
        struct.pack_into("<i", trial, p, value)
        count += 1
        shifts += control(code, p, value+8, h, total)
        if p not in pending:
            placed.append(field)
            struct.pack_into("<i", original, p, value)
    assert trial == code and original == prior
    if va in prior_fields:
        assert r["prior_fields"] == placed and [x[0] for x in placed] == prior_fields[va]
        assert r["prior_source"] == row["source"]
        previous_trial = section(r["peer_rejection"], n)
        source = row["relocations"]
        entry = files[source["path"]]["records"][source["pointer"][1]]
        assert entry["trial_sha256"] == sha(previous_trial) != sha(code)
        assert [i for i in range(n) if previous_trial[i] != code[i]] == entry["trial_difference_offsets"]
    else:
        assert not placed
    before = sum(x == y for x, y in zip(prior, code))
    initial = sum(x == y for x, y in zip(raw, code))
    assert initial == r["before_raw_equal_bytes"] and before == r["previous_equal_bytes"]
    linked += before
    unlinked += initial
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
    print(r["id"], hex(va), hex(va+n), "raw", initial, "prior", before, "exact", n, "different", 0, sha(code))
    offset += n
for va, p, dst, h, total in proof["alternatives"]:
    changed += control(body(va), p, dst-va-p-4, h, total)
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (2048, 1653, 1829, 102, 105, 326, 843)
assert offset == len(packed)
print("Fields", count, "prior", 44, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
