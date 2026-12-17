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
    files[name] = bytes.fromhex(blob.decode())
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
ledger = args.registry.read_bytes()
assert sha(ledger) == proof["registry_sha256"]
old = {r["start"]: r for r in json.loads(ledger)["windows"] if r["target"] == "node115"}
source = (root/"unlinked-code.bin").read_bytes()
assert len(source) == 324 and sha(source) == proof["source_sha256"]
for name, expected in proof["probe"].items():
    assert sha((root/"probe"/name).read_bytes()) == expected
first, second = parse(0x5cef820)[23][2], parse(0x5cef820)[38][2]
last = parse(0x4781080)[456][2]
timer = parse(0x5cf1d70)[14][2]
unwind = parse(0x5cef850)[126][2]
abort = parse(0x5cf1d70)[132][2]
registration = last-8
expected = {first: 0x5ce8da0, second: 0x5ce86d0, last: 0x5ce88e0,
            timer: 0x5ceafd0, registration: 0x5cf31f0, abort: 0x1680cab}
for slot, addr in expected.items():
    assert addr not in rows and dynamic[slot] == addr
    assert sha(body(addr)) == old[addr]["target_body_sha256"] == old[addr]["source"]["body_sha256"]
assert unwind == 0x63f0a50
roles = {43: [first, second], 136: [timer, first, second, None, unwind, abort],
         145: [registration, first, second, last, None, last, unwind, abort]}
assert proof["roles"] == {str(n): values for n, values in roles.items()}
trials = iter(sorted(proof["trials"], key=lambda item: (item[1], item[0])))
matched = set()
symbols = {}
excluded = set()
for va, (end, fde) in sorted(frames.items(), key=lambda item: (item[1][0]-item[0], item[0])):
    n = end-va
    if n not in roles:
        continue
    spec = proof["templates"][str(n)]
    raw = source[spec["offset"]:spec["offset"]+n]
    assert len(raw) == n == spec["length"] and sha(raw) == spec["unlinked_sha256"]
    trial, placements = bytearray(raw), []
    for (p, k, name, add), dst in zip(spec["relocations"], roles[n], strict=True):
        if dst is None:
            assert name == proof["templates"]["43"]["symbol"]
            handles = [u for u in matched if frames[u][0]-u == 43]
            dst = max((u for u in handles if u < va), default=min(handles))
        else:
            assert symbols.setdefault(name, dst) == dst
        assert k == (9 if dst in expected else 4) and add == -4 and trial[p:p+4] == bytes(4)
        struct.pack_into("<i", trial, p, dst-va-p-4)
        placements.append([p, k, name, dst, add])
    original = body(va)
    count = sum(a == b for a, b in zip(trial, original))
    assert [va, n, sha(trial), sha(original), count] == next(trials)
    if trial != original:
        assert va not in rows
        continue
    matched.add(va)
    if va in rows:
        build, = rows[va]["builds"]
        assert placements == build["fields"] and build["symbol"] == spec["symbol"]
    else:
        assert old[va]["source"]["body_sha256"] == sha(original) == old[va]["target_body_sha256"]
        excluded.add(va)
assert next(trials, None) is None
assert len(proof["trials"]) == 685 and len(matched) == 115 and len(excluded) == 9
assert proof["symbols"] == symbols
handles = sorted(v for v in matched if len(body(v)) == 43)
assert handles == proof["handles"] and len(handles) == 49
assert matched-excluded == set(rows)
print("ELF trials", len(proof["trials"]), "exact", len(matched), "previously exact", len(excluded))
offset = fields = shifts = alternate = corrupt = 0
others = iter(proof["alternatives"])
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    spec = proof["templates"][str(n)]
    raw = source[spec["offset"]:spec["offset"]+n]
    assert sha(raw) == r["unlinked_sha256"]
    if va in old:
        prior = r["prior"]
        src = prior["source"]
        previous = files[src["path"]][src["offset"]:src["offset"]+src["length"]]
        assert r["status"] == "upgrade" and prior["id"] == old[va]["id"] == r["id"]
        assert sha(previous) == r["prior_sha256"] == old[va]["source"]["body_sha256"]
        if prior["status"] == "length mismatch":
            assert (len(previous), n) in ((210, 136), (144, 145))
            assert old[va]["comparison_mode"] == "extent-mismatch"
        else:
            assert len(previous) == 43 and previous == raw and previous != code
        print("Previous", prior["id"], prior["status"], len(previous), sha(previous))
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
        pool = [first, second, last] if n == 43 else handles if dest in handles else []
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
expected = (10789, 530, 544, 11779)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 3240 and next(others, None) is None
for status in ("upgrade", "new"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
