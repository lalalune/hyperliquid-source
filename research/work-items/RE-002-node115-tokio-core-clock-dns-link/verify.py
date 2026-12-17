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
        if ins.mnemonic == "mov" and ins.imm_size == 4 and ins.operands[-1].type == X86_OP_IMM:
            out[ins.address-v+ins.imm_offset] = (4, 22, ins.operands[-1].imm)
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

prior_fields = {}
rejected_sources = {}
tls, = {parse(a)[p][2] for a, p in [(0x14e1e90, 23), (0x1606fd0, 36), (0x2e91590, 24)]}
assert tls == -0x1130
for u, p, dest in [
        (0x147ba80, 173, 0x15fdaf0), (0x147ae80, 173, 0x15fe100),
        (0x147cf10, 185, 0x15fe660), (0x2e8e040, 182, 0x2e913f0),
        (0x147ba80, 498, 0x15ff590), (0x147db20, 527, 0x15ff590),
        (0x147ae80, 482, 0x15febb0), (0x147e350, 507, 0x15febb0),
        (0x2e8e040, 443, 0x2e91590), (0x2e8e460, 102, 0x2e91590),
        (0x15f3120, 32, 0x15f29c0), (0x15f3420, 115, 0x15f29c0),
        (0x15eccb0, 510, 0x16074f0), (0x15ec6e0, 485, 0x16074f0),
        (0x14fc520, 29, 0x5c842e0), (0x14fc040, 29, 0x5c842e0),
        (0x14fc520, 108, 0x5c84210), (0x14fc040, 115, 0x5c84210),
        (0x14fc520, 723, 0x63fb018), (0x14fc040, 725, 0x63fb018),
        (0x14fc520, 1074, 0x63f0a50), (0x14fc040, 1243, 0x64df4c0),
        (0x2e8eef0, 44, 0x2e8f350), (0x2e8eb60, 71, 0x2e8f350),
        (0x2e916d0, 116, 0x2e8f350), (0x15fe550, 74, 0x46a577),
        (0x15fe550, 81, 0x6402d70), (0x2e84e20, 423, 0x62134e),
        (0x2e84e20, 430, 0x645b1f0), (0x2e84e20, 308, 0x64e8a28)]:
    assert u not in rows and parse(u)[p][2] == dest
for slot, dest in [(0x64e8a28, 0x5ca7d60), (0x64df6b8, 0x1680e80), (0x64e0510, 0x5ca0d20),
                   (0x64e18e0, 0x5cf6e20), (0x64df4c0, 0x1680cab), (0x64df770, 0x1680bd0)]:
    assert dynamic[slot] == dest
for a, p, m, n in [(0x46a577, 0x6402d70, 373, 26), (0x62296a, 0x645d098, 373, 26),
                   (0x62129d, 0x645b108, 32, 14)]:
    text = (b"internal error: entered unreachable code: unexpected stage" if m == 373
            else b"[internal exception] blocking task ran twice.")
    assert data[a:a+len(text)] == text
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/"+(
        b"task/core.rs" if m == 373 else b"blocking/task.rs")
    assert data[dynamic[p]:dynamic[p]+len(path)] == path
    assert struct.unpack_from("<QII", data, p-8192+8) == (len(path), m, n)
    if a != 0x46a577:
        assert data.find(text, 0x62134e-8192, 0x62134e+8192) == a
        assert abs(p-0x645b1f0) < 8192
task, register, guard, unwind, panic = 0x5cdf410, 0x64e0510, 0x64e18e0, 0x63f0a50, 0x64df4c0
prefix = [tls, 0x46a577, 0x6402d70, 0x64df6b8, task, register]
tail = [guard, unwind, panic]
external = {
    0x15fdaf0: prefix+[0x15eccb0, 0x15ff590, task, register]+tail,
    0x15fe100: prefix+[0x14fc520, 0x15febb0, task, register]+tail,
    0x15fe660: prefix+[0x14fc040, task, register, 0x15f29c0, task, register, guard, panic]+tail,
    0x2e913f0: [tls, 0x62296a, 0x645d098, 0x64df6b8, task, register, 0x2e84e20, task, register,
                0x2e91590, 0x62129d, 0x645b108, 0x64df770, 0x2e8eef0, panic]+tail}
assert external.keys() == rows.keys()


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
        if k == 22:
            assert ref["relaxation"] == "gottpoff-ie-le" and parse(va)[p] == (4, k, dst)
            rex, mov, modrm = raw[p-3:p]
            assert rex in (0x48, 0x4c) and mov == 0x8b and modrm & 0xc7 == 5
            trial[p-3:p] = bytes((0x48+((rex >> 2) & 1), 0xc7, 0xc0+(modrm >> 3)))
            value = dst
        else:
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (1367, 1118, 1118, 61, 62, 242, 677)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
