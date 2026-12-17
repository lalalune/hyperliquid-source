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

prior_fields = {0x1703450: [17, 30, 68, 77, 126, 140, 149, 165],
                0x1703500: [29, 38, 95, 202, 211, 266, 275, 313, 340, 355, 370, 379, 395],
                0x1703690: [25, 34, 97, 106, 139, 148, 192, 201, 217]}
rejected_sources = {0x1703450: 0x15d2630}
rbio, bio, unwind = 0x64e00d0, 0x64e00d8, 0x63f0a50
imports = {int(x[0], 16): x[4].split("@")[0] for line in
           subprocess.check_output(["readelf", "-Wr", node]).decode().splitlines()
           if "GLOB_DAT" in line and (x := line.split())}
assert [imports[p] for p in (rbio, bio, 0x64df750)] == ["SSL_get_rbio", "BIO_get_data", "memset"]
assert [dynamic[p] for p in (0x64df730, 0x64df770, 0x64df6b8, 0x64df848)] == [
    0x1680e60, 0x1680bd0, 0x1680e80, 0x1681e40]
assert parse(0x5cef850)[126][2] == unwind
external = {}
for va, caller, literal, location in [
        (0x15d2630, 0x14e2fb0, 0x469b33, 0x64010b0), (0x1703450, 0x1742910, 0x47e4d8, 0x640bee0),
        (0x22dedd0, 0x2a0d2a0, 0x5eabcd, 0x642d100)]:
    assert caller not in rows
    assert [parse(caller)[p][2] for p in (15, 55, 62, 73)] == [bio, literal, location, 0x64df730]
    assert data[literal:literal+41].startswith(b"assertion failed: !self.context.is_null()")
    assert struct.unpack_from("<QII", data, location-8192+8) == (65, 124, 13)
    end = [0x2312a80, unwind] if va == 0x22dedd0 else [rbio, bio, unwind]
    external[va] = [rbio, bio, rbio, bio, literal, location, 0x64df730]+end
assert [parse(0x2312a80)[p][2] for p in (6, 15)] == [rbio, bio]
for r, w, c, load, send, stop, kind, drop, filled, advance, panic in [
        (0x15d2480, 0x15d26e0, 0x15d27d0, 0x14cdcf0, 0x14cb260, 0x15d1880,
         0x15cec30, 0x15dd590, 0x469d55, 0x6401b68, 0x64018f0),
        (0x1703500, 0x1703690, 0x1703390, 0x16d5070, 0x16d42e0, 0x17259c0,
         0x16fcc10, 0x1704360, 0x47e6a1, 0x640c0d0, 0x640c028)]:
    for u, name in [(load, "SSL_read_ex"), (send, "SSL_write_ex"), (stop, "SSL_shutdown")]:
        assert u not in rows and sum(imports.get(v) == name for _, _, v in parse(u).values()) == (
            1 if u == stop else 2)
    assert data[filled:filled+61] == b"filled must not become larger than initializedfilled overflow"
    assert struct.unpack_from("<QII", data, advance-8192+8) == (65, 195, 17)
    assert struct.unpack_from("<QII", data, panic-8192+8) == (62, 182, 9)
    external[r] = [rbio, bio, 0x64df750, load, kind, rbio, bio, drop, rbio, bio, filled+46, advance,
                   0x64df770, filled, advance, 0x64df6b8, panic, 0x64df848, rbio, bio, unwind]
    external[w] = [rbio, bio, send, kind, rbio, bio, drop, rbio, bio, rbio, bio, unwind]
    external[c] = [rbio, bio, stop, kind, rbio, bio, rbio, bio, drop, rbio, bio, unwind]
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (2169, 1707, 1827, 119, 120, 267, 609)
assert offset == len(packed)
print("Fields", count, "prior", 30, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
