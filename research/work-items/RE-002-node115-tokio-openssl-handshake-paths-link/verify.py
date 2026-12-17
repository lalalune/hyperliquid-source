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

prior_fields = {0x14cdfd0: [29, 179, 299, 387, 507, 618, 628, 644, 650],
                0x16cea60: [100, 228], 0x16d4f20: [27, 36, 82, 140, 149, 247, 256, 310],
                0x175d500: [18, 119, 155, 171, 190, 196]}
rejected_sources = {0x175d500: 0x14fb520}
close, free, unwind, panic = 0x64dfe78, 0x64df4a0, 0x63f0a50, 0x64df4c0
ssl_free, bio_free, handshake = 0x64dfe68, 0x64dfe70, 0x64e0108
imports = {int(x[0], 16): x[4].split("@")[0] for line in
           subprocess.check_output(["readelf", "-Wr", node]).decode().splitlines()
           if "GLOB_DAT" in line and (x := line.split())}
assert [imports[p] for p in (close, ssl_free, bio_free, handshake, 0x64e00d0, 0x64e00d8, 0x64e00e0)] == [
    "close", "SSL_free", "BIO_meth_free", "SSL_do_handshake", "SSL_get_rbio", "BIO_get_data", "SSL_get_error"]
assert [dynamic[p] for p in (free, panic, 0x64e00e8, 0x64e08d0, 0x64e00f0)] == [
    0x635de30, 0x1680cab, 0x5bad380, 0x5bac020, 0x5c9af20]
external = {
    0x16cea60: [0x16ce230, free, free],
    0x16d4f20: [0x64e00d0, 0x64e00d8, 0x64e00e0, 0x64e00e8, 0x64e00d0, 0x64e00d8, 0x64e00e8,
                0x64e00d0, 0x64e00d8, free, 0x64e00f0]}
for config, stream, poll, reg, drop, resume, err, io_err, ssl_err in [
        (0x14fb520, 0x14ce260, 0x14cea00, 0x14f08f0, 0x14f0b60, 0x14cdfd0, 0x14cdba0, 0x14c4d00, 0x14c4f20),
        (0x175d500, 0x16d5590, 0x16fbe00, 0x1757de0, 0x1758140, 0x16d5310, 0x16d4f20, 0x16ce230, 0x16cea60)]:
    external[config] = [0x64e08d0, stream, poll, close, reg, close, reg, panic, drop, unwind, panic]
    external[resume] = [handshake, err, io_err, free, free, io_err, free, free, ssl_free, bio_free,
                        ssl_err, unwind, panic]
    assert drop not in rows and [parse(drop)[p][2] for p in (8, 22, 37, 54, 62)] == [poll, close, reg, close, reg]
    assert stream not in rows and parse(stream)[93][2] == err
    assert "openssl..ssl..error..Error" in old[ssl_err]["label"]
assert external.keys() == rows.keys()
for u, p, dest in [(0x15d1650, 198, 0x14fb520), (0x17256b0, 193, 0x175d500),
                   (0x15d09e0, 1508, 0x14cdfd0), (0x1725b10, 69, 0x16d5310),
                   (0x15ea120, 164, 0x14c4f20), (0x16d2e50, 469, 0x16ce230),
                   (0x2330020, 293, 0x64e00f0), (0x14cdba0, 321, 0x64e00f0)]:
    assert u not in rows and parse(u)[p][2] == dest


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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (2249, 2001, 2101, 62, 67, 191, 402)
assert offset == len(packed)
print("Fields", count, "prior", 25, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
