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
    files[name] = json.loads(blob) if name.endswith(".json") else bytes.fromhex(blob.decode())
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
ledger = args.registry.read_bytes()
assert sha(ledger) == proof["registry_sha256"]
old = {r["start"]: r for r in json.loads(ledger)["windows"] if r["target"] == "node115"}
prior = (root.parent/"RE-002-node115-tokio-runtime-drops-link/linked-comparison.json").read_bytes()
assert sha(prior) == proof["previous"]
prior = json.loads(prior)
facts = proof["proof"]
raw_images = {}
for key, spec in proof["templates"].items():
    if key == "option":
        raw_images[key] = (root/"unlinked-code.bin").read_bytes()
        assert sha(raw_images[key]) == proof["source_sha256"] == spec["unlinked_sha256"]
        continue
    src, rel = spec["source"], spec["relocations"]
    raw = files[src["path"]][src["offset"]:src["offset"]+src["length"]]
    assert sha(raw) == src["body_sha256"]
    raw_images[key] = raw
    refs = files[rel["path"]]
    for token in rel["pointer"]:
        refs = refs[token]
    assert spec["refs"] == [[z["offset"], z["kind"], z["addend"]] for z in refs]

registrations = sorted(va for va, n, a, b, count in prior["trials"] if a == b and n == 145)
polls = facts["polls"]
assert len(registrations) == 31 and registrations == facts["registrations"] and len(polls) == 6
assert all(u not in rows and "PollEvented" in old[u]["label"]
           and sha(body(u)) == old[u]["source"]["body_sha256"] for u in polls)
small = parse(0x1616e90)[3500][2]
large = parse(0x4783d80)[71][2]
assert dynamic[small] == 0x161a9e0 and dynamic[large] == 0x476bb00
unwind, abort = [parse(0x5cf1d70)[q][2] for q in (126, 132)]
close = parse(0x14c48d0)[89][2]
labels = {80: "socket", 184: "stream", 197: "option"}
eligible = [u for u in frames if frames[u][0]-u in (80, 148, 184, 197)]
trials = iter(sorted(proof["trials"], key=lambda t: 0 if t[1] in ("traffic", "compression") else 1))
matches, options, groups = {}, {}, {"traffic": [], "compression": []}
for va in sorted(eligible, key=lambda v: (len(body(v)) != 148, v)):
    n = len(body(va))
    if n == 148:
        pairs = [("compression", [small]*5+[unwind, abort]),
                 ("traffic", [small, small, large, small, large, unwind, abort])]
        alternatives = {small: [small, large], large: [small, large]}
    else:
        reg = sorted(registrations, key=lambda u: abs(va-u))[0]
        i = registrations.index(reg)
        alternatives = {reg: registrations[max(0, i-2):i+3]}
        sub = [close, reg]
        for group in ("traffic", "compression") if n != 80 else ():
            addrs = groups[group]
            dst = sorted(addrs, key=lambda u: abs(va-u))[0]
            alternatives[dst] = addrs
            sub.extend([dst, dst])
        for u in polls:
            alternatives[u] = polls
        pairs = [(labels[n], [u]+sub+sub+[unwind, abort]+([abort] if n != 80 else [])) for u in polls]
    for label, dests in pairs:
        refs = proof["templates"][label]["refs"]
        trial = bytearray(raw_images[label])
        for (p, k, a), dst in zip(refs, dests, strict=True):
            struct.pack_into("<i", trial, p, dst-va-p+a)
        original = body(va)
        count = sum(a == b for a, b in zip(trial, original))
        assert [va, label, dests, sha(trial), sha(original), count] == next(trials)
        if original == trial:
            assert va not in matches
            matches[va], options[va] = dests, alternatives
            if n == 148:
                groups[label].append(va)
assert groups == facts["groups"]
assert len(eligible) == 593 and len(proof["trials"]) == 2714 and next(trials, None) is None
assert set(rows) == set(matches) and len(rows) == 35
print("ELF extents", len(eligible), "placement trials", len(proof["trials"]), "exact", len(matches))
offset = fields = shifts = alternate = corrupt = 0
others = iter(proof["alternatives"])
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    spec = proof["templates"][build["template"]]
    assert [x[3] for x in build["fields"]] == matches[va]
    raw = raw_images[build["template"]]
    assert sha(raw) == r["unlinked_sha256"]
    if va in old:
        src = old[va]["source"]
        previous = files[src["path"]][src["offset"]:src["offset"]+src.get("length", n)]
        assert r["id"] == old[va]["id"] and r["status"] == "upgrade"
        assert sha(previous) == r["prior_sha256"] == src["body_sha256"]
        if "prior" in r:
            assert r["prior"]["source"] == src and len(previous) != n
            print("Previous", r["id"], "length mismatch", len(previous), sha(previous))
        else:
            assert previous == raw
    else:
        assert r["status"] == "new"
    decoded = parse(va)
    trial = bytearray(raw)
    build, = r["builds"]
    for field, c in zip(build["fields"], build["controls"], strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off and add == -4 and decoded[p] == (4, 4 if k == 4 else None, dest)
        value = dest-va-p-4
        struct.pack_into("<i", trial, p, value)
        fields += 1
        shifts += control(code, p, value+8, h, count)
        pool = options[va].get(dest, [])
        for other in pool:
            if other == dest:
                continue
            start, pos, alt, h, count = next(others)
            assert start == va and p == pos and other == alt
            alternate += control(code, pos, other-va-pos-4, h, count)
    assert trial == code
    assert sum(a == b for a, b in zip(raw, code)) == r["before_raw_equal_bytes"]
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
        corrupt += 1
    print(r["status"], hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "fields", len(build["fields"]))
expected = (4045, 281, 291, 1720)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 507 and next(others, None) is None
for status in ("upgrade", "new"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
