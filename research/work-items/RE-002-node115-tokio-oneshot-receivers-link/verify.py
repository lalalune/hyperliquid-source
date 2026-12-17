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
tls, = {parse(a)[p][2] for a, p in [(0x14e1e90, 23), (0x2e91590, 24)]}
assert tls == -0x1130
memcpy, = [int(x[0], 16) for line in subprocess.check_output(["readelf", "-Wr", node]).decode().splitlines()
           if "GLOB_DAT" in line and (x := line.split()) and x[4].split("@")[0] == "memcpy"]
register, defer, restore, panic, fmt, arc = 0x64e0510, 0x64e0520, 0x64e0528, 0x64df4c0, 0x64df6b8, 0x64dfdf8
assert [dynamic[p] for p in (register, defer, restore, panic, fmt, arc)] == [
    0x5ca0d20, 0x5cf3b90, 0x5cf2ff0, 0x1680cab, 0x1680e80, 0x2e8a6a0]
assert parse(0x146cf90)[215][2] == parse(0x15aad90)[187][2] == arc
coop, unwind = parse(0x14e1e90)[359][2], parse(0x14e1e90)[479][2]
assert parse(0x1607270)[369][2] == 0x5cdf410 and parse(0x1607270)[412][2] == coop
assert [parse(u)[p][2] for u, p in [(0x1607270, 109), (0x16d3330, 570), (0x2cdc7e0, 70)]] == [
    0x15b6cc0, 0x16f0f10, 0x26a05f0]
assert parse(0x15f2880)[74][2] == parse(0x15aad90)[152][2] == 0x15f1950
assert parse(0x16cde70)[74][2] == parse(0x16cd3a0)[128][2] == 0x16cd580
for u in (0x2c947e0, 0x2c948f0):
    assert len(body(u)) == 30 and [parse(u)[p][2] for p in (20, 26)] == [0x2ca2bc0, 0x2c8ad10]
    assert [parse(0x2b774d0)[p][2] for p in (274, 289)] == [0x2ca2bc0, 0x2c8ad10]
assert parse(0x2c94750)[117][2] == 0x2c948f0
assert parse(0x1730e80)[309][2] == 0x16d5700
external = {0x16d5700: [memcpy, 0x16cd580]}
constants = [p for p in range(0x430400, 0xb9ea40, 16) if struct.unpack_from("<QQ", data, p) == (0, 5)]
assert constants == [0x451570, 0x640230]
for va, caller, p, text, site, local, drop in [
        (0x1606fd0, 0x15cf500, 43, 0x46a6cc, 0x6402f08, 0x15b6cc0, 0x15f1950),
        (0x16d5ad0, 0x16d69d0, 43, 0x47ced8, 0x640a5a8, 0x16f0f10, 0x16cd580),
        (0x2ce2a40, 0x2b774d0, 47, 0x60f7c3, 0x644f308, 0x26a05f0, 0x2c947e0)]:
    assert {caller, local, drop}.isdisjoint(rows) and parse(caller)[p][2] == va
    assert data[text:text+21] == b"called after complete"
    assert struct.unpack_from("<QII", data, site-8192+8) == (63, 1291, 13)
    assert data[dynamic[site]:dynamic[site]+63].endswith(b"tokio/src/sync/oneshot.rs")
    assert parse(local)[67][2] == panic
    external[va] = [tls, text, site, fmt, local, register, 0x5cdf410, register, coop, defer,
                    constants[0], memcpy, memcpy, arc, memcpy, drop, panic, restore, unwind, panic]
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (2194, 1938, 1938, 62, 62, 255, 547)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
