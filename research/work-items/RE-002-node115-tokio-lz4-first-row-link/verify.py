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

va = 0x4782260
r, = rows.values()
assert r["start"] == va and (r["end"], r["fde"]) == frames[va]
assert va not in old and r["status"] == "new" and r["offset"] == 0
assert packed == body(va) and r["length"] == len(packed) == 406
assert r["sha256"] == sha(packed)
raw = (root/"unlinked-code.bin").read_bytes()
assert sha(raw) == r["unlinked_sha256"] == proof["source_sha256"]
prior = "research/work-items/RE-002-node115-tokio-lz4-collector-link/"
neg = files[prior+"linked-comparison.json"]["iterator"]
previous = files[prior+"iterator-negative.bin"]
assert r["earlier_negative"] == neg
assert len(previous) == neg["raw_length"] == 405 and sha(previous) == neg["raw_sha256"]
assert neg["target_sha256"] == sha(packed)
caller, q = proof["caller"]
assert (caller, q) == (0x477d970, 33) and parse(caller)[q] == (4, 4, va)
print("Prior", len(previous), sha(previous), "from", hex(caller))
ins = list(decoder.disasm(packed, va))
pairs = [(a, b) for a, b in zip(ins, ins[1:]) if a.mnemonic == "cmovb" and b.mnemonic == "cmovae"]
assert len(pairs) == 3 and all(a.operands[0].reg == b.operands[0].reg for a, b in pairs)
assert sum(i.mnemonic == "xchg" and i.disp == 16 for i in ins) == 3
assert sum(i.mnemonic == "divsd" for i in ins) == 1
assert all(i.mnemonic != "call" for i in ins)
build, = r["builds"]
expected = [0x451210, 0x450170]
assert struct.unpack_from("<II", data, expected[0]) == (0x43300000, 0x45300000)
assert struct.unpack_from("<dd", data, expected[1]) == (2.0**52, 2.0**84)
assert [sha(data[u:u+16]) for u in expected] == proof["constants"]
trial = bytearray(raw)
decoded = parse(va)
shifts = 0
offsets = [302, 314]
for field, c, dst, pos in zip(build["fields"], build["controls"], expected, offsets, strict=True):
    p, k, name, dest, addend = field
    off, h, count = c
    assert p == pos == off and dst == dest and k == 2
    # Some Capstone versions report width two for the 66-prefixed movapd.
    width, role, address = decoded[p]
    if p == 314:
        assert width in (2, 4) and packed[p-4:p] == bytes.fromhex("660f2815")
        assert any(i.mnemonic == "movapd" and i.address+i.size == va+p+4 for i in ins)
    else:
        assert width == 4
    assert role is None and address == dst == pc(va+p)
    assert addend == -4 and raw[p:p+4] == bytes(4)
    value = dest-va-p+addend
    struct.pack_into("<i", trial, p, value)
    shifts += control(packed, p, value+8, h, count)
assert trial == packed
assert sum(a == b for a, b in zip(raw, packed)) == r["before_raw_equal_bytes"] == 398
changed = 0
for base, p, other, h, count in proof["alternatives"]:
    assert base == va and other == expected[1-offsets.index(p)]
    changed += control(packed, p, other-va-p-4, h, count)
assert (shifts, len(proof["alternatives"]), changed) == (2, 2, 4)
for i in range(len(trial)):
    trial[i] ^= 1
    assert trial != packed
    trial[i] ^= 1
print(hex(va), "to", hex(r["end"]), "unlinked 398 linked 406 different 0", sha(packed))
print("Shifted", len(expected), shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", len(trial))
