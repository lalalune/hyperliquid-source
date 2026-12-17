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
    files[name] = json.loads(blob) if name.endswith(".json") else blob
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
ledger = args.registry.read_bytes()
assert sha(ledger) == proof["registry_sha256"]
old = {r["start"]: r for r in json.loads(ledger)["windows"] if r["target"] == "node115"}

va = 0x2ab0370
row = old[va]
r, = rows.values()
assert r["id"] == row["id"] and r["start"] == va
assert (r["end"], r["fde"]) == frames[va]
assert r["end"]-va == len(packed) == r["length"] == 292
assert r["offset"] == 0 and packed == body(va)
assert sha(packed) == row["target_body_sha256"] == r["sha256"]
assert r["prior"]["source"] == row["source"] and r["prior"]["evidence"] == row["evidence"]
src = row["source"]
previous = bytes.fromhex(files[src["path"]].decode())[src["offset"]:src["offset"]+src["length"]]
assert len(previous) == 287 and sha(previous) == src["body_sha256"] == r["prior_sha256"]
print("Prior", len(previous), sha(previous))
raw = (root/"unlinked-code.bin").read_bytes()
assert sha(raw) == proof["source_sha256"] == r["unlinked_sha256"]
assert raw[:258] == previous[:258] and raw[268:] == previous[263:]
for blob in (previous, raw):
    seq = [(i.address, i.mnemonic, i.op_str) for i in decoder.disasm(blob, 0) if 258 <= i.address < len(blob)-24]
    print("Capacity check", len(blob), seq)
    if blob is previous:
        assert seq == [(258, "test", "rsi, rsi"), (261, "jle", "0x113")]
    else:
        assert seq == [(258, "mov", "rax, rsi"), (261, "neg", "rax"), (264, "jo", "0x118"), (266, "jae", "0x118")]
build, = r["builds"]
near = parse(0x2c96930)
timer = parse(0x2abc7e0)
first, second, free, panic, resume = [near[q][2] for q in [70, 129, 183, 218, 283]]
assert [timer[q][2] for q in (38, 55, 126, 132)] == [first, second, resume, panic]
assert [dynamic[q] for q in (first, second, free, panic)] == [0x5ce8da0, 0x5ce86d0, 0x635de30, 0x1680cab]
expected = [first, 0x2ab0780, second, 0x2abc7e0, free, 0x2abc7e0, panic, panic, free, resume]
assert near[112][2] == 0x2c96c90 and near[141][2] == near[210][2] == 0x2ca0790
for u in [0x2ab0780, 0x2c96c90, 0x5ce8da0, 0x5ce86d0, 0x635de30, 0x1680cab]:
    assert old[u]["source"]["body_sha256"] == old[u]["target_body_sha256"] == sha(body(u))
trial = bytearray(raw)
decoded = parse(va)
shifts = 0
offsets = [70, 112, 129, 141, 183, 210, 218, 247, 276, 288]
for field, c, dst, pos in zip(build["fields"], build["controls"], expected, offsets, strict=True):
    p, k, name, dest, addend = field
    off, h, count = c
    assert p == pos == off and dst == dest and name
    assert decoded[p] == (4, 4 if k == 4 else None, dst)
    assert addend == -4 and raw[p:p+4] == bytes(4)
    value = dest-va-p+addend
    struct.pack_into("<i", trial, p, value)
    shifts += control(packed, p, value+8, h, count)
assert trial == packed
assert sum(a == b for a, b in zip(raw, packed)) == r["before_raw_equal_bytes"] == 258
alternates = set()
changed = 0
for base, p, other, h, count in proof["alternatives"]:
    assert base == va and (p, other) not in alternates
    alternates.add((p, other))
    changed += control(packed, p, other-va-p-4, h, count)
assert (shifts, len(alternates), changed) == (10, 9, 16)
for i in range(len(trial)):
    trial[i] ^= 1
    assert trial != packed
    trial[i] ^= 1
print(hex(va), "to", hex(r["end"]), "unlinked 258 linked 292 different 0", sha(packed))
print("Shifted", len(expected), shifts, "alternatives", len(alternates), changed)
print("Single-bit failures", len(trial))
