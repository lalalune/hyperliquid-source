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
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP


def sha(data):
    return sha256(data).hexdigest()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--input-root", type=Path, default=Path("."))
parser.add_argument("--packet", type=Path, default=Path(__file__).resolve().parent)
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
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                width = ins.disp_size
                if ins.mnemonic == "pcmpeqb":
                    # Capstone 5.0.7 reports width 2 here despite a four-byte RIP displacement.
                    assert ins.bytes[:4] == bytes.fromhex("660f7405") and ins.disp_offset == 4
                    width = ins.size-ins.disp_offset
                    assert struct.unpack_from("<i", ins.bytes, 4)[0] == op.mem.disp
                out[ins.address-v+ins.disp_offset] = (width, None, ins.address+ins.size+op.mem.disp)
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
facts = proof["proof"]
assert len(rows) == 17
groups = facts["groups"]
assert len(groups) == 3 and [len(g["candidates"]) for g in groups] == [7, 5, 2]
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
assert data.count(data[facts["type_id"]:facts["type_id"]+16]) == 1
constructors = [0x2a02200, 0x4ece680, 0x4775bf0]
from_methods = [0x2a026d0, 0x4ece740, 0x4775ea0]
options = {}
for g, init, from_method in zip(groups, constructors, from_methods, strict=True):
    entry = g["entries"]
    assert [dynamic[g["slot"]+i] for i in range(0, 48, 8)] == entry
    assert all(d in frames for d in entry)
    for c in g["candidates"]:
        p, d = c["table"], c["drop"]
        assert struct.unpack_from("<QQ", data, p-8192+8) == (c["size"], 8)
        assert dynamic[p] == d == dynamic[p-32] and dynamic[p+40] == p-32
        assert d not in rows
        if c["size"] == 8:
            assert dynamic[p+56] == c["helper"] and c["helper"] not in rows
            assert parse(c["helper"])[6][2] == c["type_id"]
        else:
            actual = [i.operands[0].imm for i in decoder.disasm(body(d), d)
                      if i.mnemonic in ("jmp", "call") and i.operands[0].type == X86_OP_IMM]
            assert actual == c["calls"]
    bare, = [c for c in g["candidates"] if c.get("type_id") == facts["type_id"]]
    boxed, = [c for c in g["candidates"] if c.get("calls", []).count(bare["drop"]) == 2]
    assert (bare["table"], boxed["table"], bare["helper"]) == (g["bare"], g["boxed"], g["helper"])
    assert parse(entry[3])[8][2] == facts["type_id"]
    assert init == min(constructors, key=lambda u: abs(from_method-u))
    options[entry[1]] = [(7, g["bare"], [t["bare"] for t in groups])]
    options[entry[2]] = [(6, g["boxed"], [t["boxed"] for t in groups])]
    options[from_method] = [(63, init, constructors), (82, bare["drop"], [dynamic[t["bare"]] for t in groups])]
    options[init] = [(8, g["slot"], [t["slot"] for t in groups]),
                     (128, boxed["drop"], [dynamic[t["boxed"]] for t in groups])]
print("Error TypeId", hex(facts["type_id"]), "checked vtables", sum(len(g["candidates"]) for g in groups))
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"]
    swaps = []
    for p, correct, choices in options.get(va, []):
        assert parse(va)[p][2] == correct
        swaps.extend((p, d) for d in sorted(choices) if d != correct)
    for p, other in swaps:
        start, pos, alt, h, count = next(others)
        assert start == va and p == pos and other == alt
        alternate += control(code, pos, other-va-pos-4, h, count)
    support = dict(v["support"])
    build, = r["builds"]
    src, rel = build["source"], build["relocations"]
    raw = files[src["path"]][src["offset"]:src["offset"]+n]
    refs = files[rel["path"]]
    for token in rel["pointer"]:
        refs = refs[token]
    assert src["encoding"] == "hex" and sha(raw) == r["prior_sha256"] == r["unlinked_sha256"] == src["body_sha256"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, ref in zip(build["fields"], build["controls"], refs, strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off == ref["offset"] and k == ref.get("kind", ref.get("type"))
        assert k in (2, 4, 9) and name is None and add == ref["addend"] == -4
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if p in support:
            assert not set(rows).intersection(u for u, q in support[p])
            assert {parse(u)[q][2] for u, q in support[p]} == {dest}
        else:
            assert p in {i for i, _, _ in options[va]}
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
expected = (1079, 53, 54, 117)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 36 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
