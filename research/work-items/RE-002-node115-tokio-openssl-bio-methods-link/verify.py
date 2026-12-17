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

prior_fields = {}
rejected_sources = {}
unwind, panic, close = 0x63f0a50, 0x64df4c0, 0x64dfe78
free, alloc, oom = 0x64df4a0, 0x64df480, 0x64df490
new, data_slot, init, release = 0x64e0570, 0x64e0578, 0x64e0580, 0x64dfe70
stack = 0x64e00e8
imports = {int(x[0], 16): x[4].split("@")[0] for line in
           subprocess.check_output(["readelf", "-Wr", node]).decode().splitlines()
           if "GLOB_DAT" in line and (x := line.split())}
assert [imports[p] for p in (new, data_slot, init, release, close)] == [
    "BIO_new", "BIO_set_data", "BIO_set_init", "BIO_meth_free", "close"]
assert [imports[p] for p in range(0x64e0530, 0x64e0570, 8) if p != 0x64e0558] == [
    "BIO_meth_new", "BIO_meth_set_write", "BIO_meth_set_read", "BIO_meth_set_puts",
    "BIO_meth_set_ctrl", "BIO_meth_set_create", "BIO_meth_set_destroy"]
assert [dynamic[p] for p in (0x64e0558, stack, free, alloc, oom, panic)] == [
    0x5badd60, 0x5bad380, 0x635de30, 0x6355830, 0x141e251, 0x1680cab]
assert data[0x44e3c0:0x44e3c5] == b"rust\0"
external = {}
for u, parent, write, read, put, ctrl, destroy, poll, reg, state, boxed, stream in [
        (0x14e2c70, 0x14ce260, 0x14e32e0, 0x14e3100, 0x14e30d0, 0x14e2fb0, 0x14e3480,
         0x14cea00, 0x14d5970, 0x14d41f0, 0x14d44b0, 0x14d6020),
        (0x17425d0, 0x16d5590, 0x1742c40, 0x1742a60, 0x1742a30, 0x1742910, 0x1742de0,
         0x16fbe00, 0x1741360, 0x1740bc0, 0x1740cd0, 0x1741400)]:
    assert {parent, write, read, put, ctrl, destroy, poll, reg, state, boxed, stream}.isdisjoint(rows)
    assert parse(parent)[26][2] == u and parse(put)[35][2] == write
    assert parse(write)[72][2] == 0x5cdfc90 and parse(read)[108][2] == 0x5cdfa50
    assert [parse(v)[p][2] for v, p in [(write, 35), (read, 38), (ctrl, 15), (destroy, 14)]] == [0x64e00d8]*4
    assert parse(destroy)[30][2] == state == parse(boxed)[8][2]
    assert [parse(state)[p][2] for p in (9, 23, 31)] == [poll, close, reg]
    assert [parse(stream)[p][2] for p in (8, 22, 37)] == [poll, close, reg]
    external[u] = [0x44e3c0, 0x64e0530, write, 0x64e0538, read, 0x64e0540, put, 0x64e0548, ctrl, 0x64e0550,
                   0x64e0558, 0x64e0560, destroy, 0x64e0568, stack, stack, poll, close, reg, stack, stack, stack,
                   stack, stack, release, alloc, new, data_slot, init, stack, state, free, release, oom, free, release,
                   unwind, boxed, close, reg, panic, release, stream, unwind, panic, state, release, unwind, panic]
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (1662, 1291, 1291, 98, 99, 214, 388)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
