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

prior_fields = {0x14e3ee0: [235, 264, 435, 730, 753, 759],
                0x16e4bc0: [41, 111, 122, 261, 351, 369, 395, 416, 422],
                0x175e0f0: [182, 204, 230, 727, 750, 756], 0x175e3f0: [91, 299],
                0x2a1b7f0: [36, 47, 112, 235, 264, 438, 558, 712, 725, 751, 766, 774, 780]}
rejected_sources = {0x175e3f0: 0x14e41e0, 0x2a1b7f0: 0x2a1b4e0}
memcpy, alloc, fail, panic, unw, index_fail = 0x64df508, 0x64df480, 0x64df490, 0x64df4c0, 0x63f0a50, 0x64df570
external = {0x16e4bc0: [memcpy, memcpy, alloc, memcpy, 0x64c70e0, 0x64df870, 0x64df498, 0x16e6900, panic,
                       0x16e6900, unw, panic]}
endpoints = [
    (0x14e3ee0, 0x14e41e0, 0x14e9620, 0x14e8f30, 0x14e8970, 0x14e9980, 0x14d4f60, 0x14d3cc0, 0x63faf70),
    (0x175e0f0, 0x175e3f0, 0x170b6f0, 0x1713100, 0x170a8a0, 0x170ba50, 0x1757c30, 0x1757a00, 0x640fbe8),
    (0x2a1b4e0, 0x2a1bb00, 0x2491ab0, 0x2490100, 0x248f460, 0x2491e10, 0x29eca70, 0x29e0ee0, 0x6445470),
    (0x2a1b7f0, 0x2a1bc50, 0x2491ab0, 0x2490100, 0x248f460, 0x2492330, 0x29eca70, 0x29e0ee0, 0x6445488),
]
sites = [(0x14e4320, 131, 327, 53, 506), (0x175e530, 136, 330, 53, 458),
         (0x2a1bda0, 131, 327, 53, 506), (0x2a1c6b0, 129, 455, 49, 399)]
for entry, site in zip(endpoints, sites, strict=True):
    va, fin, reserve, poll, reset, send, drop, cleanup, loc = entry
    err = 0x64e6fc8 if va == 0x2a1b7f0 else 0x64e05c0
    external[fin] = [send, err, drop, reset, err]
    if va == 0x175e0f0:
        prefix = [reserve, poll, alloc, fail, memcpy, send, err, drop, drop, reset, err, drop]
    else:
        prefix = [reserve, poll, reset, alloc, fail, err, memcpy, send, err, drop, drop, drop]
    external[va] = prefix+[loc, index_fail, cleanup, unw, panic]
    v, *positions = site
    assert v not in rows and [parse(v)[p][2] for p in positions] == [reserve, poll, reset, send]
    assert cleanup not in rows and len(body(cleanup)) == 62 and parse(cleanup)[58][2] == drop
    n, line, col = struct.unpack_from("<QII", data, loc-8192+8)
    path = data[dynamic[loc]:dynamic[loc]+n]
    assert (line, col) == ((357, 28) if va == 0x2a1b7f0 else (356, 28))
    assert path.endswith(b"/src/proto/h2/mod.rs")
assert external.keys() == rows.keys()
assert parse(0x16e67d0)[13][2] == 0x16e6900
assert struct.unpack_from("<QII", data, 0x64c70e0-8192+8) == (78, 1047, 49)
for slot, dest in [(alloc, 0x6355830), (fail, 0x141e251), (0x64df498, 0x141e264),
                   (0x64df870, 0x1681dc0), (panic, 0x1680cab), (index_fail, 0x16817e0)]:
    assert dynamic[slot] == dest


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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (4795, 4411, 4555, 100, 102, 237, 600)
assert offset == len(packed)
print("Fields", count, "prior", 36, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
