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

previous = {0x232b860, 0x58238a0, 0x2b79e30, 0x2b7a140, 0x5ab6ce0}
free, panic, unwind = 0x64df4a0, 0x64df4c0, 0x63f0a50
resume, after = 0x64e1360, 0x64e1368
external = {
    0x2b79e30: [0x604c9c, 0x2b788e0, 0x2aaa0e0, 0x2aa8ca0, free, 0x2700010, free, 0x2b7a0b0,
                0x644aff0, resume, 0x644aff0, after, free, unwind, unwind, free, unwind, 0x2ac3470,
                unwind, panic],
    0x2b7a140: [0x604cac, 0x2700cc0, 0x2b7a290, 0x2ac5520, free, 0x644b008, resume, 0x644b008,
                after, unwind, 0x2ac5520, free, unwind, panic],
    0x5ab6ce0: [0x93a0f8, 0x5ab5be0, 0x5a59590, 0x64bb1b8, resume, 0x64bb1b8, after, unwind,
                0x5a59590, unwind, panic]
}
for u, x, y in [(0x232b860, 0x2cd6aa0, 0x2cd6de0), (0x58238a0, 0x58200f0, 0x5820410),
                (0x5823750, 0x581ec90, 0x581f160)]:
    external[u] = [x, 0x64df480, 0x64df498, y, free, 0x64df498, free, unwind]
    assert (frames[x][0]+15) & ~15 == y
assert external.keys() == rows.keys()
for u, offsets in [(0x2b79e30, (43, 474, 461, 117)), (0x2b7a140, (31, 235, 222, 115)),
                   (0x5ab6ce0, (34, 204, 191, 119))]:
    t = external[u][0]
    assert tuple(t+x-u for x in struct.unpack_from("<4i", data, t)) == offsets
    assert set(offsets) <= {i.address-u for i in decoder.disasm(body(u), u)}
for v, p, q in [(0x2b67e50, 2392, 0x2b788e0), (0x2b67e50, 1638, 0x2b7a290),
                (0x2b67e50, 2723, 0x2b7a0b0), (0x2a9d0a0, 83, 0x2aaa0e0), (0x2a9d0a0, 223, 0x2aa8ca0),
                (0x2b67e50, 501, 0x2ac3470), (0x2b67e50, 1706, 0x2ac5520), (0x5ab2e60, 1610, 0x5ab5be0),
                (0x5a41000, 122, 0x5a59590), (0x5cef850, 126, unwind)]:
    assert v not in rows and parse(v)[p][2] == q
for slot, dest in [(0x64df480, 0x6355830), (0x64df498, 0x141e264), (free, 0x635de30), (panic, 0x1680cab),
                   (resume, 0x1681e80), (after, 0x1681e60)]:
    assert dynamic[slot] == dest
for q, path, n, c in [(0x644aff0, b"net_utils/src/tcp/read.rs", 19, 110),
                      (0x644b008, b"net_utils/src/tcp/write.rs", 11, 17),
                      (0x64bb1b8, b"net_utils/src/tcp/write.rs", 15, 120)]:
    assert data[dynamic[q]:dynamic[q]+len(path)] == path
    assert struct.unpack_from("<QII", data, q-8192+8) == (len(path), n, c)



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
    n = r["length"]
    assert r["offset"] == offset
    assert (va+n, r["fde"]) == frames[va] and r["end"] == va+n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    build, = r["builds"]
    raw = section(build["source"], n)
    assert sha(raw) == r["unlinked_sha256"]
    if va in previous:
        row = old[va]
        assert r["status"] == "upgrade" and row["id"] == r["id"] and row["target_body_sha256"] == sha(code)
        assert section(row["source"], n) == raw and r["prior_sha256"] == sha(raw)
        assert r["previous_equal_bytes"] == r["before_raw_equal_bytes"]
        assert lookup(row["relocations"]) == lookup(build["relocations"])
    else:
        assert r["status"] == "new" and not any(u < va+n and q["end"] > va for u, q in old.items())
    prior = raw
    trial = bytearray(raw)
    relocs = lookup(build["relocations"])
    pending = {x["offset"] for x in relocs}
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
    assert not placed
    before = sum(x == y for x, y in zip(prior, code))
    initial = sum(x == y for x, y in zip(raw, code))
    assert initial == r["before_raw_equal_bytes"] == before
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (2201, 1952, 1952, 69, 74, 128, 246)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
