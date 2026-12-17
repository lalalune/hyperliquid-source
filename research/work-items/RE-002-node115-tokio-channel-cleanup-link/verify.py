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
assert len(rows) == 10
channel = proof["groups"]["chan7channel"]
inner = proof["groups"]["ArcInner"]
guard = proof["groups"]["Guard"]
abort = proof["groups"]["drop_abort_handle"]
drain = proof["groups"]["mpsc..chan..Rx"]
assert set(channel+inner+guard+abort+drain) == set(rows)
rel = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        at, _, kind, value = line.split()
        rel[int(at, 16)] = int(value, 16)
unwind, = {parse(u)[len(body(u))-10][2] for u in (0x15fb550, 0x15fb750)}


def direct(u):
    return [dst for p, (size, k, dst) in parse(u).items() if k == 4 and body(u)[p-1] == 0xe8 and dst != unwind]


expected = {}
cells = []
for va, (slot, siblings, cell) in zip(abort, proof["proof"]["tables"], strict=True):
    assert rel[slot] == va and siblings == [rel[slot+t] for t in (-40, -24, -8, 8)]
    assert not set(siblings).intersection(rows) and set.intersection(*[set(direct(u)) for u in siblings]) == {cell}
    cells.append(cell)
    expected[va] = {0: cell}
pop_choices = []
for parent, child, pop, payload in proof["proof"]["parents"]:
    assert parent not in rows
    calls = direct(parent)
    assert calls[-1] == child
    pop_choices.append(pop)
    if payload is None:
        assert child in drain and calls[:-1] == [pop]*4
        expected[child] = {0: pop, 2: pop}
    else:
        assert child in guard and calls.count(pop) == 3 and calls.count(payload) in (2, 4)
        pop_choices.append(payload)
        expected[child] = ({0: pop, 1: pop, 2: payload} if calls.count(payload) == 2 else
                           {0: pop, 1: payload, 2: pop, 3: payload})
        expected[min(inner, key=lambda u: abs(child-u))] = {0: pop, 1: payload}
for va in channel:
    expected[va] = {5: min(inner, key=lambda u: abs(u-va))}
assert set(expected) == set(rows)


files = {}
for name, pinned in proof["pins"].items():
    path = Path("research/work-items")/name
    blob = (inputs/path).read_bytes()
    assert sha(blob) == pinned
    files[str(path)] = json.loads(blob) if name.endswith(".json") else blob

fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"]
    shifts_at = {}
    for idx, winner in expected[va].items():
        p = r["builds"][0]["fields"][idx][0]
        choices = inner if va in channel else cells if va in abort else pop_choices
        assert winner in choices
        shifts_at[p] = choices, winner
    for p, (options, winner) in sorted(shifts_at.items()):
        assert parse(va)[p] == (4, 4, winner)
        for d in options:
            if d != winner:
                start, pos, alt, h, count = next(others)
                assert start == va and p == pos and d == alt
                alternate += control(code, pos, d-va-pos-4, h, count)
    support = dict(v["support"])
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
        if va not in channel or p not in shifts_at:
            assert va not in {u for u, q in support[p]}
            assert {parse(u)[q][2] for u, q in support[p]} == {dest}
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
expected = (1891, 57, 57, 294)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 79 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
