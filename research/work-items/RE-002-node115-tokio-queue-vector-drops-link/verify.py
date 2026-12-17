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

prior_fields = {0x5b4b0a0: [42, 221, 227], 0x2e9a0c0: [20, 123, 131]}
rejected_sources = {0x5b4b0a0: 0x153e080, 0x2e9a0c0: 0x2e699c0}
free, panic, unwind = 0x64df4a0, 0x64df4c0, 0x63f0a50
assert [dynamic[s] for s in [free, panic]] == [0x635de30, 0x1680cab]
assert parse(0x2e8f350)[202][2] == unwind
external = {}
for u, table, helper, wrapper, source, p in [
        (0x153e080, 0x4669b8, 0x1538d70, 0x1537c70, 0x1537b90, 37),
        (0x5b4b0a0, 0x93de7c, 0x5b1f600, 0x5b168a0, 0x5b11980, 31)]:
    assert {source, helper, wrapper}.isdisjoint(rows)
    assert parse(source)[p][2] == parse(wrapper)[37][2] == helper
    assert parse(wrapper)[64][2] == parse(helper)[33][2] == parse(helper)[297][2] == free
    assert len(body(helper)) == 333 and len(body(wrapper)) == 90
    other = parse(wrapper)[19][2]
    assert parse(source)[p-18][2]+28 == other
    assert [other+x-wrapper for x in struct.unpack_from("<7i", data, other)] == [41, 32, 5, 32, 5, 5, 68]
    cases = [table+x-u for x in struct.unpack_from("<7i", data, table)]
    assert cases == [137, 123, 80, 123, 80, 80, 48]
    src = rows[u]["builds"][0]["source"]
    raw = files[src["path"]][src["offset"]:src["offset"]+231]
    ins = {i.address: i for i in decoder.disasm(raw, 0)}
    assert [ins[p].mnemonic for p in cases] == ["cmp", "lea", "add", "lea", "add", "add", "mov"]
    assert ins[108].op_str == "rax, 6" and ins[114].op_str == "rax, dword ptr [r14 + rax*4]"
    assert ins[118].op_str == "rax, r14" and ins[121].op_str == "rax"
    external[u] = [table, free, helper, wrapper, unwind, panic]
for u, spin, receiver, message, slot, arc in [
        (0x2e699c0, 0x2e686c0, 0x2e696e0, 0x2e67d70, 0x64e89c8, 0x2e6f580),
        (0x2e9a0c0, 0x2e99240, 0x2e99de0, 0x2e988f0, 0x64dfdb0, 0x2e8a590)]:
    assert {spin, receiver, message, arc}.isdisjoint(rows)
    assert parse(spin)[123][2] == parse(spin)[246][2] == slot
    assert parse(receiver)[277][2] == parse(receiver)[711][2] == slot
    assert parse(message)[393][2] == parse(message)[831][2] == slot
    assert dynamic[slot] == arc and len(body(arc)) == 107
    aliases = {p for p in dynamic if p != slot and dynamic[p] == arc}
    assert aliases and aliases <= {a[2] for a in proof["alternatives"] if a[:2] == [u, 27]}
    external[u] = [free, slot, free, unwind]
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (732, 655, 676, 20, 20, 50, 131)
assert offset == len(packed)
print("Fields", count, "prior", 6, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
