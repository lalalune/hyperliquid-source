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

prior_fields = {0x2e884f0: [77, 174, 313, 336, 426, 454, 469, 491, 499, 519, 527, 552, 576, 607, 613],
                0x2e889f0: [454, 469, 506, 534, 639, 645]}
rejected_sources = {0x2e884f0: 0x15fb920, 0x2e889f0: 0x2e6e7c0}
free, panic, fail, unwind = 0x64df4a0, 0x64df4c0, 0x64df830, 0x63f0a50
assert [dynamic[x] for x in [free, panic, fail]] == [0x635de30, 0x1680cab, 0x1680c10]
assert parse(0x2e8f350)[202][2] == unwind
memcpy, = [int(x[0], 16) for line in subprocess.check_output(["readelf", "-Wr", node]).decode().splitlines()
           if "GLOB_DAT" in line and (x := line.split()) and x[4].split("@")[0] == "memcpy"]
for u, p, dst in [
        (0x15afd50, 66, 0x15fb920), (0x15afd50, 195, 0x15fbb90),
        (0x15d8530, 102, 0x15fbe20), (0x2e70270, 75, 0x2e6e7c0),
        (0x2e95380, 401, 0x2e884f0), (0x2e95380, 632, 0x2e88760),
        (0x2e8c660, 82, 0x2e889f0), (0x15f2880, 74, 0x15f1950),
        (0x15f1950, 29, 0x15f6600), (0x15eeb70, 126, 0x15f6600),
        (0x2e87240, 29, 0x2e87ab0), (0x2e86f50, 126, 0x2e87ab0),
        (0x2e6dfc0, 67, 0x2e6e280), (0x2e87110, 67, 0x2e87c80),
        (0x15ec360, 709, 0x15f6680), (0x15f6cc0, 446, 0x15f6680),
        (0x146cf90, 215, 0x64dfdf8), (0x146cf90, 128, 0x64dfdf0),
        (0x29ed170, 51, 0x64e6ec0), (0x1471620, 199, 0x64dfe28)]:
    assert u not in rows and parse(u)[p][2] == dst
external = {}
for va, msg, result, sender, arc in [
        (0x15fb920, 0x6402258, 0x15f1950, 0x15f23c0, 0x64dfdf8),
        (0x15fbb90, 0x6402258, 0x15eeb70, 0x15ef510, 0x64dfdf0),
        (0x15fbe20, 0x6402258, None, 0x15f6680, 0x64dfe48),
        (0x2e6e7c0, 0x64571a8, 0x2e6e280, 0x2e6df30, 0x64e6ec0),
        (0x2e884f0, 0x645b980, 0x2e87240, 0x2e87330, 0x64dfdf8),
        (0x2e88760, 0x645b980, 0x2e86f50, 0x2e87190, 0x64dfdf0),
        (0x2e889f0, 0x645b980, 0x2e87c80, 0x2e87080, 0x64dfe28)]:
    assert sender not in rows and result not in rows
    assert dynamic[msg] == dynamic[msg+24]
    assert data[dynamic[msg]:dynamic[msg]+63].endswith(b"tokio/src/sync/oneshot.rs")
    assert struct.unpack_from("<QII", data, msg-8192+8) == (63, 623, 39)
    assert struct.unpack_from("<QII", data, msg-8192+32) == (63, 644, 50)
    n = len(body(sender))
    assert [parse(sender)[n-p][2] for p in (52, 18, 10, 4)] == [arc, arc, unwind, panic]
    pair = [msg, fail, msg+24, fail, arc, panic, arc, panic]
    if not result:
        calls = [free, arc, arc, arc]+pair+[arc, free]
    elif len(body(va)) == 649:
        calls = [result, arc, arc, arc]+pair+[arc, result]
    else:
        calls = [result, memcpy, arc, memcpy, arc, arc]+pair+[memcpy, arc, result]
    external[va] = calls+[sender, unwind, panic]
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
        assert (ref["offset"], ref.get("kind", ref.get("type")), ref["addend"]) == (p, k, a)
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (4400, 3877, 3961, 131, 135, 543, 1150)
assert offset == len(packed)
print("Fields", count, "prior", 21, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
