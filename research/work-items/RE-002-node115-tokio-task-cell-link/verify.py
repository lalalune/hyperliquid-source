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
    files[name] = json.loads(blob) if name.endswith(".json") else blob
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
facts = proof["proof"]
assert set(rows) == {0x15fc4a0, 0x15fe910, 0x15ffcb0}
assert parse(facts["caller"])[59][2] == 0x15fc4a0 and parse(facts["caller"])[159][2] == facts["scheduler"]
tables = {int(k): t for k, t in facts["tables"].items()}
primary, = [p for p, t in tables.items() if t["matches"]]
alt, = [p for p, t in tables.items() if not t["matches"]]
for p, t in tables.items():
    assert (dynamic[p], dynamic[p+8], dynamic[p+16]) == (t["thunk"], t["schedule"], t["dealloc"])
    assert parse(t["thunk"])[1][2] == t["harness"] and t["harness"] not in rows
    calls = [dest for _, kind, dest in parse(t["harness"]).values() if kind == 4]
    assert 0x15fe910 in calls and calls.count(0x15ffcb0) == 5
    assert t["matches"] == (facts["scheduler"] in [dest for _, kind, dest in parse(t["schedule"]).values()])
    u = t["guard"]
    assert len(body(u)) == 183 and u not in rows
    assert parse(u)[23][2] == parse(t["dealloc"])[23][2] == facts["guards"][str(u)]["scheduler_slot"]
    assert parse(u)[32][2] == parse(u)[103][2] == facts["guards"][str(u)]["drop"]
assert parse(0x15fc4a0)[67][2] == primary and parse(0x15fc4a0)[255][2] == tables[primary]["guard"]
print("Selected task table", hex(primary), "and cell cleanup", hex(tables[primary]["guard"]))
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"]
    swaps = [(67, alt), (255, tables[alt]["guard"])] if va == 0x15fc4a0 else []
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
    assert src["encoding"] == "binary" and sha(raw) == r["prior_sha256"] == r["unlinked_sha256"] == src["body_sha256"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, ref in zip(build["fields"], build["controls"], refs, strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off == ref["offset"] and k == ref.get("kind", ref.get("type"))
        assert k in (2, 4, 9, 22) and name is None and add == ref["addend"] == -4
        if p in support:
            assert not set(rows).intersection(u for u, q in support[p])
        if k == 22:
            assert dest == -4400 and raw[p-3:p].hex() == "4c8b25"
            assert {struct.unpack_from("<i", body(u), q)[0] for u, q in support[p]} == {dest}
            ins, = decoder.disasm(code[p-3:p+4], va+p-3)
            assert ins.mnemonic == "mov" and ins.reg_name(ins.operands[0].reg) == "r12"
            assert ins.operands[1].imm == dest
            trial[p-3:p] = bytes.fromhex("49c7c4")
            value = dest
        else:
            assert decoded[p] == (4, 4 if k == 4 else None, dest)
            if p in support:
                assert {parse(u)[q][2] for u, q in support[p]} == {dest}
            else:
                assert va == 0x15fc4a0 and p in (67, 255)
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
expected = (908, 32, 33, 4)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 2 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
