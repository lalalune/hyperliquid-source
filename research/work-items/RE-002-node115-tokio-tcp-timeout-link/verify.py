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
    files[name] = json.loads(blob) if name.endswith(".json") else bytes.fromhex(blob.decode())
facts = proof["proof"]
assert set(rows) == {0x26a05f0, 0x2b698f0}
guard = facts["guard"]
assert len(facts["guards"]) == 8 and guard == max(u for u in facts["guards"] if u < 0x26a05f0)
for u in facts["guards"]:
    literal = parse(u)[4][2]
    assert len(body(u)) == 37 and data[literal:literal+80].startswith(b"fatal runtime error: thread local panicked on drop")
assert facts["tls"] == facts["initializer"]-0x1180 == -4400
assert [(i, c) for i, c in enumerate(data[0x63f0ba0+80:0x63f0ba0+160]) if c] == [(8, 2), (70, 2)]
for u, p in facts["tls_sites"]:
    assert u not in rows and struct.unpack_from("<i", body(u), p)[0] == facts["tls"]
jump = facts["jump"]
assert facts["states"] == [jump+d for d in struct.unpack_from("<4i", data, jump)]
assert [u-0x2b698f0 for u in facts["states"]] == [116, 439, 426, 176]
assert set(facts["states"]) <= {i.address for i in decoder.disasm(body(0x2b698f0), 0x2b698f0)}
assert pc(0x2b698f0+52) == 0x26a05f0 and parse(0x2b698f0)[103][2] == jump
assert parse(0x26a05f0)[59][2] == guard
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"]
    if va == 0x26a05f0:
        swaps = [(59, u) for u in facts["guards"] if u != guard]
    else:
        peer = parse(0x2b780d0)
        swaps = [(52, 0x15b6cc0), (103, peer[100][2]), (429, peer[401][2]), (442, peer[414][2])]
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
        assert k in (2, 4, 9, 22) and name is None and add == ref["addend"] == -4
        if k == 22:
            assert p == 17 and dest == facts["tls"] and raw[14:17] == b"\x4c\x8b\x3d"
            ins, = decoder.disasm(code[14:21], va+14)
            assert ins.mnemonic == "mov" and ins.reg_name(ins.operands[0].reg) == "r15"
            assert ins.operands[1].imm == dest
            trial[p-3:p] = b"\x49\xc7\xc7"
        else:
            assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if p in support:
            assert not set(rows).intersection(u for u, q in support[p])
            assert {parse(u)[q][2] for u, q in support[p]} == {dest}
        value = dest if k == 22 else dest-va-p-4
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
expected = (568, 22, 22, 35)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 11 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
