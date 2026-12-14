"""Check complete FDEs, disjoint predictions, instructions and corruptions."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess


import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP


def sha(data):
    return sha256(data).hexdigest()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--input-root", type=Path, default=Path("."))
inputs = parser.parse_args().input_root
root = Path(__file__).resolve().parent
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


def parse(v):
    out = {}
    size = 0
    for ins in decoder.disasm(body(v), v):
        size += ins.size
        if (ins.mnemonic == "call" or ins.mnemonic.startswith("j")) and ins.operands[0].type == X86_OP_IMM:
            out[ins.address-v+ins.imm_offset] = (ins.imm_size, 4, ins.operands[0].imm)
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                out[ins.address-v+ins.disp_offset] = (ins.disp_size, None, ins.address+ins.size+op.mem.disp)
    assert size == len(body(v))
    return out


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
rows = {r["start"]: r for r in proof["records"]}
assert len(rows) == 61
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        pointers[int(addr, 16)] = int(value, 16)
sources = []
for va, h, refs in proof["proof"]["callers"]:
    assert va not in rows and sha(body(va)) == h
    for p, d in refs:
        assert parse(va)[p] == (4, None, d)
    sources.append({d for p, d in refs})
slots = set.intersection(*sources)
assert slots == {0x64dfdb8, 0x64dfdc8}
for s, va, h in proof["proof"]["helpers"]:
    assert pointers[s] == va and s in slots and va not in rows and sha(body(va)) == h
lineage = {}
for v, t, ab, d in proof["proof"]["lineage"]:
    assert pointers[t+16] == v and pointers[t+40] == ab and ab not in rows
    assert parse(ab)[22] == (4, 4, d)
    lineage[v] = d
assert len(lineage) == len(set(lineage.values())) == 4
print("Arc slots", *map(hex, sorted(slots)), "interleaved callbacks", len(lineage))
files = {}
for name, expected in proof["pins"].items():
    path = Path("research/work-items")/name
    blob = (inputs/path).read_bytes()
    assert sha(blob) == expected
    files[str(path)] = json.loads(blob) if name.endswith(".json") else blob

fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    cohort = {a for a, x in rows.items() if x["unlinked_sha256"] == r["unlinked_sha256"]}
    assert v["seed"] in cohort and va == v["start"]
    if v["seed"] == 0x2ab7860:
        peers = cohort-{va}
    else:
        if v["seed"] == 0x15e3550:
            assert cohort == set(lineage)
            order = sorted(cohort, key=lineage.get)
        else:
            order = sorted(cohort)
        pairs = [order[i:i+2] for i in range(0, len(order), 2)]
        pair, = [set(x) for x in pairs if va in x]
        peers = pair-{va}
    assert sorted(peers) == v["peers"]
    assert all(rows[x]["end"] <= va or end <= x for x in peers)
    key = v["key"]
    if key is not None:
        assert key in (23, 27)
        other, = {pc(x+key) for x in peers}
        assert {pc(va+key), other} == slots and v["alternatives"] == [other]
        start, alt, h, count = next(others)
        assert start == va and alt == other
        alternate += control(code, key, alt-va-key-4, h, count)
    else:
        assert v["seed"] in (0x2ab7860, 0x16005e0) and not v["alternatives"]
    build, = r["builds"]
    src, rel = build["source"], build["relocations"]
    raw = files[src["path"]][src["offset"]:src["offset"]+n]
    refs = files[rel["path"]]
    for token in rel["pointer"]:
        refs = refs[token]
    assert sha(raw) == r["unlinked_sha256"] == src["body_sha256"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, ref in zip(build["fields"], build["controls"], refs, strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off == ref["offset"] and k == ref.get("kind", ref.get("type"))
        assert k in (2, 4, 9) and name is None and add == ref["addend"] == -4
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if p != key:
            assert {pc(x+p) for x in peers} == {dest}
        value = dest-va-p-4
        struct.pack_into("<i", trial, p, value)
        fields += 1
        shifts += control(code, p, value+8, h, count)
    assert trial == code
    assert sum(a == b for a, b in zip(raw, code)) == r["before_raw_equal_bytes"]
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
        corrupt += 1
    print(r["status"], hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "fields", len(refs))
order = sorted(lineage)
assert len(proof["address_trials"]) == 4
for start, other, digest, count in proof["address_trials"]:
    assert order[order.index(start) ^ 1] == other
    trial = bytearray(body(start))
    for p, k, _, dest, add in rows[start]["builds"][0]["fields"]:
        if p != 27:
            struct.pack_into("<i", trial, p, pc(other+p)-start-p-4)
    assert sha(trial) == digest and count > 0 and sum(a != b for a, b in zip(body(start), trial)) == count
    print("Rejected plain address order", hex(start), hex(other), count, "differences")
assert len(packed) == offset == corrupt == 20701
assert (fields, shifts, alternate) == (778, 807, 58)
assert len(proof["alternatives"]) == 52 and next(others, None) is None
for status in ("upgrade", "new"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
