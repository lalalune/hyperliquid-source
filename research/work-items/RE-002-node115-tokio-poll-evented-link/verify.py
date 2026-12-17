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

va = 0x4781080
row = old[va]
r, = rows.values()
assert r["id"] == row["id"] and r["start"] == va
assert (r["end"], r["fde"]) == frames[va]
assert r["end"]-va == len(packed) == r["length"] == 571
assert r["offset"] == 0 and packed == body(va)
assert sha(packed) == row["target_body_sha256"] == r["sha256"]
assert r["prior"]["source"] == row["source"] and r["prior"]["evidence"] == row["evidence"]
src = row["source"]
previous = bytes.fromhex(files[src["path"]].decode())[src["offset"]:src["offset"]+src["length"]]
assert len(previous) == 312 and sha(previous) == src["body_sha256"] == r["prior_sha256"]
print("Prior", len(previous), sha(previous))
raw = (root/"unlinked-code.bin").read_bytes()
spec = json.loads((root/"compiler.json").read_bytes())
assert sha(raw) == r["unlinked_sha256"] == spec["sha256"] and spec == proof["compiler"]
build, = r["builds"]
ext = [
    0x64e12c0, 0x64dffc8, 0x64e12c8, 0x475aea0, 0x94d466, 0x64c6458, 0x64c6540, 0x64df6a0, 0x4780bd0,
    0x64dfe78, 0x94ca03, 0x64c6678, 0x64df770, 0x64e01f8, 0x64e0f38, 0x64e0f38, 0x64dfe38, 0x64e0f38,
    0x64df4c0, 0x5cee460, 0x4780bd0, 0x64df4c0, 0x64df4c0, 0x64dfe78, 0x63f0a50,
]
assert all(parse(u)[q][2] == ext[13] and parse(u)[s][2] == parse(u)[t][2] == ext[14]
           for u, q, s, t in proof["mutex_witnesses"])
assert dynamic[ext[13]] == 0x5bb59d0 and dynamic[ext[14]] == 0x5bb5650
assert dynamic[ext[5]] == ext[19] and dynamic[ext[5]+24] == 0x5ca5610
assert struct.unpack_from("<QQ", data, ext[5]-8192+8) == (8, 8)
for index in (4, 6, 10, 11):
    p = spec["refs"][index][0]
    asset = spec["assets"][str(p)]
    address = ext[index]
    if "suffix" in asset:
        n, line, col = struct.unpack_from("<QII", data, address-8192+8)
        path = data[dynamic[address]:dynamic[address]+n]
        assert path.endswith(b"/z_vendor/tokio"+asset["suffix"].encode())
        assert line == asset["line"] and col == asset["column"]
    else:
        assert sha(data[address:address+asset["length"]]) == asset["literal_sha256"]
trial = bytearray(raw)
decoded = parse(va)
shifts = 0
for field, c, ref, dst in zip(build["fields"], build["controls"], spec["refs"], ext, strict=True):
    p, k, name, dest, addend = field
    off, h, count = c
    assert ref == [p, k, addend] and p == off and dst == dest and name is None
    assert decoded[p] == (4, 4 if k == 4 else None, dst+addend+4)
    assert addend == -4 and raw[p:p+4] == bytes(4)
    value = dest-va-p+addend
    struct.pack_into("<i", trial, p, value)
    shifts += control(packed, p, value+8, h, count)
assert trial == packed
assert sum(a == b for a, b in zip(raw, packed)) == r["before_raw_equal_bytes"] == 471
alternates = set()
changed = 0
for base, p, other, h, count in proof["alternatives"]:
    assert base == va and (p, other) not in alternates
    alternates.add((p, other))
    changed += control(packed, p, other-va-p-4, h, count)
tables = {k for k in dynamic if dynamic.get(k+24) == 0x5ca5610
          and struct.unpack_from("<QQ", data, k-8192+8) == (8, 8)}
assert len(tables) == 32 and min(tables, key=lambda k: abs(k-ext[6])) == ext[5]
tables.remove(ext[5])
coupled = 0
for k, drop, h, count in proof["coupled"]:
    tables.remove(k)
    assert dynamic[k] == drop
    wrong = bytearray(packed)
    struct.pack_into("<i", wrong, 274, k-va-278)
    struct.pack_into("<i", wrong, 516, drop-va-520)
    assert wrong != packed and sha(wrong) == h and sum(a != b for a, b in zip(wrong, packed)) == count
    coupled += count
assert not tables and (shifts, len(alternates), changed, coupled) == (26, 35, 83, 202)
for i in range(len(trial)):
    trial[i] ^= 1
    assert trial != packed
    trial[i] ^= 1
print(hex(va), "to", hex(r["end"]), "unlinked 471 linked 571 different 0", sha(packed))
print("Shifted", len(ext), shifts, "alternatives", len(alternates), changed, "table/drop pairs", len(proof["coupled"]), coupled)
print("Single-bit failures", len(trial))
