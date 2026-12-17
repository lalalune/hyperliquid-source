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
    files[name] = json.loads(blob) if name.endswith(".json") else bytes.fromhex(blob.decode()) if name.endswith(".hex") else blob
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
ledger = args.registry.read_bytes()
assert sha(ledger) == proof["registry_sha256"]
old = {r["start"]: r for r in json.loads(ledger)["windows"] if r["target"] == "node115"}

prior_fields = {
    0x2e89430: [197, 224, 271, 328, 336, 360, 366],
    0x2e8a6a0: [86, 140, 148, 154],
    0x2e8a9b0: [103, 154, 162, 168],
    0x2e8eef0: [35],
    0x2e8f050: [66, 165, 188, 233, 239],
    0x2e91bd0: [106, 131, 156, 192, 282, 315, 383, 399, 407, 426, 455, 472, 537, 566, 572, 578, 584]}
rejected_sources = {}
free, panic, arc, unwind = 0x64df4a0, 0x64df4c0, 0x64dfdc0, 0x63f0a50
assert [dynamic[s] for s in (free, panic, arc)] == [0x635de30, 0x1680cab, 0x5ce8580]
assert [dynamic[parse(0x146cf90)[p][2]] for p in (215, 128)] == [0x2e8a6a0, 0x2e8a9b0]
assert parse(0x2e89790)[48][2] == parse(0x2e895b0)[147][2] == 0x2e89d20
for u, p, dst in [
        (0x146c650, 181, arc), (0x146c7d0, 342, arc), (0x2e8d930, 54, arc),
        (0x2e8e7b0, 709, 0x2e8f050), (0x2e91e20, 11, 0x2e91bd0), (0x2e93300, 566, 0x2e91bd0),
        (0x2e8a020, 67, free), (0x2e8a020, 118, free), (0x2e8a020, 126, unwind),
        (0x2e8eb60, 71, 0x2e8f350), (0x2e916d0, 142, 0x2e8f350), (0x2e8ef20, 137, 0x2e8f350),
        (0x2e8eff0, 16, 0x2e8ef20), (0x2e91590, 154, 0x2e8ef20), (0x2e8f020, 43, 0x2e8ef20),
        (0x2e878e0, 47, 0x2e95090), (0x2e89be0, 47, 0x2e95090), (0x2e94ab0, 47, 0x2e95090),
        (0x2e87890, 13, 0x2e95210), (0x2e91b70, 8, 0x2e99de0)]:
    assert u not in rows and parse(u)[p][2] == dst
for addr, n in ((0x2e8f530, 111), (0x2e91aa0, 205), (0x2e92000, 694), (0x2e92320, 75)):
    group = proof["uses"]["groups"][str(n)]
    anchor = 0x2e8f050 if n == 111 else 0x2e91bd0
    assert min(group, key=lambda v: abs(v-anchor)) == addr
    for peer in group:
        assert peer not in rows and len(body(peer)) == n
        sites = {111: [(54, arc), (93, arc), (101, unwind), (107, panic)],
                 205: [(102, free), (187, free), (195, unwind), (201, panic)],
                 694: [(284, 0x2e99de0)], 75: [(13, 0x2e95210), (36, free), (63, free), (71, unwind)]}
        assert all(parse(peer)[p][2] == dest for p, dest in sites[n])
external = {
    0x2e89430: [free]*4+[unwind, 0x2e8a020, unwind, panic],
    0x2e8a6a0: [0x2e89790, free, 0x2e89790, free, unwind, panic],
    0x2e8a9b0: [0x2e895b0, free, 0x2e895b0, free, unwind, panic],
    0x2e8eef0: [free, 0x2e8f350],
    0x2e8f050: [arc, free, 0x2e8ef20, arc, 0x2e8f020, panic, 0x2e8f530, panic, arc, unwind, panic],
    0x2e91bd0: [free, free, free, 0x2e95090, free, free, 0x2e95210, free, 0x2e92000, free, free, unwind,
                free, free, 0x2e91aa0, panic, free, 0x2e92320, 0x2e92000, unwind, panic, panic, panic]}
assert prior_fields.keys() == external.keys() == rows.keys()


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
    else:
        assert not placed
    if va in rejected_sources:
        rejected = bytearray(raw)
        for ref, dest in zip(relocs, external[rejected_sources[va]], strict=True):
            p = ref["offset"]
            struct.pack_into("<i", rejected, p, dest-va-p-4)
        assert rejected == section(r["peer_rejection"], n) and rejected != code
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (1579, 1371, 1523, 56, 59, 198, 388)
assert offset == len(packed)
print("Fields", count, "prior", 38, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
