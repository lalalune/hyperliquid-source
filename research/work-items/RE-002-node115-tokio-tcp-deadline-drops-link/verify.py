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

a, b, free, panic, unwind = 0x64dfdc8, 0x64dfdb8, 0x64df4a0, 0x64df4c0, 0x63f0a50
assert [dynamic[q] for q in (a, b, free, panic)] == [0x5ce8da0, 0x5ce86d0, 0x635de30, 0x1680cab]
timer, sleep = 0x5a52490, 0x5a423a0
assert parse(sleep)[63][2] == parse(sleep)[78][2] == timer
assert parse(0x2a9e950)[63][2] == parse(0x2a9e950)[78][2] == 0x2abc7e0
h, e, c = 0x5a47120, 0x5a462f0, 0x5a47700
lh, le, lc = 0x2aaa0e0, 0x2aa8ca0, 0x2aaa460
wt, rt, ct, connect = 0x5a44d30, 0x5a3fbc0, 0x5a419f0, 0x5a41f10
write, body_drop, error = 0x5a47f20, 0x5a59590, 0x5a4b8f0
assert proof["witnesses"] == dict(listener_header=lh, listener_exact=le, listener_chunks=lc,
                                  header=h, exact=e, chunks=c, write_body=body_drop,
                                  write_timeout=wt, write_transfer=write, read_timeout=rt,
                                  connect_timeout=ct, connect=connect)
for caller, group in [
        (0x2a9d0a0, [(83, lh), (223, le)]), (0x2aa1c40, [(83, lh), (112, le)]),
        (0x2b7a290, [(3958, lc), (4643, lc)]), (0x5a3ae50, [(212, h), (247, e)]),
        (0x5a3bb70, [(73, h), (132, h), (176, e), (237, e)]),
        (0x5ab5be0, [(3585, c), (4245, c)]),
        (0x5a3d8e0, [(53, body_drop)]), (0x5a40000, [(30, body_drop)]), (0x5a41000, [(122, body_drop)]),
        (0x5ab2e60, [(2065, wt), (2862, wt)]), (0x59f73d0, [(2927, write), (4621, rt), (8348, rt)]),
        (0x5a41550, [(90, write)]), (0x5ab2680, [(1150, ct), (1824, ct)]),
        (0x5a4aa40, [(96, connect)]), (0x5a55a90, [(73, connect)]),
        (0x5ab3b90, [(628, 0x5a5be00), (1322, 0x5a5be00), (1979, 0x5a5be00)]),
        (0x5a439a0, [(10, error)]), (0x5a4a6f0, [(309, error)])]:
    assert caller not in rows
    for p, dest in group:
        assert parse(caller)[p] == (4, 4, dest)
external = {
    0x2ac3470: [le, free, lh, free, unwind],
    0x2ac5520: [lc, free, free, unwind, free, free, unwind],
    0x5a3bb10: [write, free, free, unwind],
    rt: [h, a, e, free, b, timer, free, sleep, panic, timer, unwind, panic],
    0x5a419b0: [body_drop],
    ct: [connect, a, b, timer, timer, panic, sleep, unwind, panic],
    connect: [0x5a5be00, error, error, unwind, error, unwind, panic, unwind],
    wt: [body_drop, a, b, timer, sleep, panic, timer, unwind, panic],
    0x5a45960: [h, e, free, free, rt, free, free, unwind],
    0x5a46730: [h, h, rt, e, free, e, free, free, unwind, unwind],
    0x5a46b70: [rt, h, e, free, free, unwind, unwind],
    0x5a47e40: [ct, connect, unwind],
    write: [wt, body_drop, body_drop, unwind],
    0x5a483f0: [wt, body_drop, unwind],
    0x5a485d0: [connect, connect, ct, unwind],
    body_drop: [c, free, free, unwind, free, free, unwind],
    0x5a5b2e0: [connect, free, ct, free, unwind],
    0x5a5c270: [write, free, free, unwind],
}
for u in (lh, le, lc, 0x2aa91e0, 0x2aaa730):
    external[u] = [a, b, 0x2abc7e0, 0x2abc7e0, panic, unwind]
for u in (h, e, c, 0x5a466a0, 0x5a47790, 0x5a47a00):
    external[u] = [a, b, timer, timer, panic, unwind]
assert set(rows) == set(external)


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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (4441, 3891, 3891, 176, 182, 496, 1284)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
