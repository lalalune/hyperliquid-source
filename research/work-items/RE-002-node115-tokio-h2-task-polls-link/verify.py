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
    assert v not in rows
    if len(body(v)) == 5 and body(v)[0] == 0xe9:
        return parse(v)[1][2]
    return v


def calls(v):
    assert v not in rows
    return [dest for size, kind, dest in parse(v).values() if size == 4 and kind == 4 and dest in frames]


peer, tls = 0x2e8e040, -0x460
common = parse(peer)[122][2]
messages = [parse(peer)[p][2] for p in (595, 602, 613, 620, 627, 638, 645, 652, 663, 670, 677, 688)]
begin, end, free, unwind, panic = [parse(peer)[p][2] for p in (714, 721, 808, 866, 999)]
assert dynamic[free] == 0x635de30 and dynamic[panic] == 0x1680cab
assert parse(peer)[737][2] == tls and parse(peer)[748][2] == tls+8
cleanup = [begin, end, tls, tls]
for table, poll, stage, pair, task, dealloc, core, addr, slot, target in proof["uses"]["groups"]:
    assert indirect(table) == poll
    schedule, raw_drop, read, release = [indirect(table+p) for p in (8, 16, 24, 40)]
    assert not {stage, pair, task, dealloc, core, schedule, raw_drop, read, release}.intersection(rows)
    assert stage in calls(read) and len(body(stage)) == 169
    assert parse(stage)[112][2] == parse(dealloc)[48][2]
    slot_field = 23 if len(body(raw_drop)) == 230 else 27
    assert parse(raw_drop)[slot_field][2] == parse(dealloc)[27][2]
    assert task in calls(pair) and dealloc in calls(pair)
    if len(body(task)) == 247:
        assert calls(task).count(0x16dc270) == 2
        assert 0x16dc270 in calls(core)
    else:
        assert task in calls(core)
    assert slot in [dest for _, _, dest in parse(schedule).values()] and target in calls(schedule)
    diagnostic = [parse(release)[p][2] for p in (36, 43, 54)]
    assert diagnostic == [0x94cff5, 0x64c5f20, 0x64df730]
    r = rows[poll]
    src = r["builds"][0]["source"]
    raw = files[src["path"]][src["offset"]:src["offset"]+r["length"]]
    blocks = [addr+x+(i//4)*16 for i, x in enumerate(struct.unpack_from("<8i", data, addr))]
    starts = {ins.address for ins in decoder.disasm(raw, poll)}
    assert all(b in starts for b in blocks)
    assert blocks[2] == blocks[4] and blocks[3] == blocks[6] and blocks[7] == blocks[4]+13
    assert blocks[0] == poll+r["builds"][0]["fields"][0][0]+13
    external[poll] = [addr, common, core, addr, slot, target, *diagnostic, dealloc,
                      task, task, task, pair, task, *messages, *cleanup, free, free, unwind,
                      *cleanup, task, *cleanup, panic]
assert len(rows) == 12 and external.keys() == rows.keys()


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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (12526, 10514, 10514, 528, 545, 2688, 5961)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
