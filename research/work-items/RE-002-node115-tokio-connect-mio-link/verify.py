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

poll, write, cancel = 0x2b13800, 0x2e4bf40, 0x5a5be00
external = {
    poll: [0x6044f4, 0x64c5858, 0x64e0848, 0x64c5858, 0x5cf24b0, 0x64dfe78, 0x64e14d8,
           0x64e14e0, 0x64dffc8, 0x26ead80, 0x64dfe78, 0x2abbe70, 0x6437868, 0x64df830,
           0x6449360, 0x64e1360, 0x6449360, 0x64e1368, 0x63f0a50, 0x64dfe78, 0x2abbe70,
           0x64df4c0, 0x64dfe78, 0x63f0a50, 0x2ab8760, 0x63f0a50, 0x64df4c0],
    write: [0x5cf2650],
    cancel: [0x4ee5320, 0x64dfe78, 0x5a518e0, 0x64dfe78, 0x64dfe78, 0x5a518e0, 0x63f0a50, 0x64df4c0],
}
assert set(external) == set(rows)
for addr, line, column in [(0x64c5858, 164, 18), (0x6437868, 302, 26), (0x6449360, 144, 92)]:
    n, l, c = struct.unpack_from("<QII", data, addr-8192+8)
    assert (l, c) == (line, column)
    path = data[dynamic[addr]:dynamic[addr]+n]
    assert path.endswith(b"/tokio/src/io/poll_evented.rs" if line == 302 else b"/tokio/src/net/tcp/stream.rs")
assert {int(k) for k, v in proof["uses"].items() if not v} == {0x6437868, 0x6449360}
for addr, witnesses in proof["uses"].items():
    for u, q in witnesses:
        assert u not in rows and parse(u)[q] == (4, None, int(addr))
table = 0x6044f4
dispatch = [table+x-poll for x in struct.unpack_from("<4i", data, table)]
assert dispatch == [38, 423, 410, 131]
starts = {ins.address-poll for ins in decoder.disasm(body(poll), poll)}
assert set(dispatch).issubset(starts)
assert [parse(0x2ab8760)[q][2] for q in (8, 37)] == [0x26ead80, 0x2abbe70]
assert [parse(0x5a4fb20)[q][2] for q in (8, 37)] == [0x4ee5320, 0x5a518e0]
assert {parse(u)[81][2] for u in (0x15ceb30, 0x1708c00, 0x2cece20)} == {0x5cf2650}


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
    if va == poll:
        assert r["prior_fields"] == placed and len(placed) == 12
        assert r["prior_source"] == row["source"]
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (703, 565, 612, 36, 36, 26, 76)
assert offset == len(packed)
print("Fields", count, "prior", 12, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
