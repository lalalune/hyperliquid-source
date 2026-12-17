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
external = {}


def indirect(slot):
    v = dynamic[slot]
    if v not in rows and len(body(v)) == 5 and body(v)[0] == 0xe9:
        return parse(v)[1][2]
    return v


shared = [0x94cff5, 0x64c5f20, 0x64df730]
secondary = [0x94cfc6, 0x64c5f08, 0x64df730]
unwind, start, finish, tls, free = 0x63f0a50, 0x64dfe88, 0x64dfe90, -0x460, 0x64df4a0
assert [parse(0x2e8dea0)[p][2] for p in (161, 168, 179, 206, 213, 224)] == shared+secondary
for table in (0x6402320, 0x6402370, 0x64025f0, 0x64026e0, 0x6402730, 0x6402b40,
              0x640aa70, 0x640aac0, 0x640ab10, 0x640ab60, 0x640ad40, 0x640ae30, 0x645d048):
    poll, slow, release, stop = [indirect(table+p) for p in (0, 32, 40, 48)]
    assert {poll, release}.isdisjoint(rows)
    assert [parse(release)[p][2] for p in (36, 43, 54)] == shared
    ops = list(parse(poll).values())
    refs = [dest for size, k, dest in ops if size == 4 and k == 4 and dest in frames]
    repeated, = {x for x in refs if refs.count(x) == 5}
    index = refs.index(repeated)
    assert refs[index:index+3] == [repeated]*3 and refs[index+4] == repeated
    dealloc, pair = refs[index-1], refs[index+3]
    assert all(v not in rows and v in frames for v in (dealloc, pair, repeated))
    values = [v for _, _, v in ops]
    assert all(x in values for x in [unwind, start, finish, free, tls, tls+8])
    assert values.count(tls) == values.count(tls+8) == 3
    if table != 0x645d048:
        external[slow] = [repeated, *shared, dealloc, *secondary, unwind, start, finish,
                          tls, tls, free, free, unwind]
    else:
        assert slow == 0x2e8dea0 and parse(slow)[187][2] == dealloc
    external[stop] = [repeated, repeated, pair, dealloc, *shared, start, finish, tls, tls]
assert len(rows) == 25 and external.keys() == rows.keys()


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
        assert p == off and dst == dest and raw[p:p+4] == bytes(4)
        if k == 23:
            assert a in (0, 8) and parse(va)[p] == (4, 23, dst+a)
            value = dst+a
        else:
            assert k in (2, 4, 9) and a in (-4, 12)
            assert parse(va)[p] == (4, 4 if k == 4 else None, dst+a+4)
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
    field, = [r for r in rows[va]["builds"][0]["fields"] if r[0] == p]
    value = dst+field[4] if field[1] == 23 else dst-va-p+field[4]
    changed += control(body(va), p, value, h, total)
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (8384, 7087, 7087, 335, 344, 1546, 4154)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
