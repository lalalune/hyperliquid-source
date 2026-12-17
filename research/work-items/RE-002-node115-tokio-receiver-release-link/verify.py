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
assert len(rows) == 6
rel = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        at, _, kind, value = line.split()
        rel[int(at, 16)] = int(value, 16)
routes = {r["start"]: r for r in proof["proof"]["routes"]}
assert set(routes) == set(rows)
fixed = proof["proof"]["constants"]
for key, group in proof["proof"]["donors"].items():
    assert all(u not in rows for u, p in group)
    assert len(group) == 2 and {parse(u)[p][2] for u, p in group} == {fixed[key]}
rx = root.parent/"RE-002-node115-tokio-mpsc-receivers-link"
pop_lib = (rx/"linked-comparison.json").read_bytes()
assert sha(pop_lib) == "e4e31ccff7c8b26eb33013db279772d4ed4092a03df4d0e1e56b23636000d438"
templates = json.loads(pop_lib)["templates"]
source = (rx/"unlinked-code.bin").read_bytes()
assert sha(source) == "61dc2001863df26331cda9b2012d17365c11a5c2eb8e5748f74faab91911806a"


def direct(u):
    return [dst for p, (size, k, dst) in parse(u).items() if k == 4 and body(u)[p-1] == 0xe8
            and dst != fixed["unwind"]]


for va, spec in routes.items():
    u, slot, slow, far, near, guard = (spec[k] for k in ("caller", "slot", "slow", "remote", "pop", "guard"))
    assert not set(rows).intersection({u, slow, far, near, guard})
    assert direct(u) == [va] and parse(u)[8] == (4, 4, va)
    assert [d for size, k, d in parse(u).values() if k is None] == [slot, slot, fixed["panic"]]
    assert rel[slot] == slow and direct(slow) == [far] and near in direct(guard)
    assert fixed["cleanup"] in {d for w, k, d in parse(guard).values() if k is None}
    for profile, dst in ((16, far), (1, near)):
        t, = [t for t in templates if t["units"] == profile and t["symbol"] == spec["symbol"]]
        raw = source[t["offset"]:t["offset"]+t["length"]]
        assert sha(raw) == t["sha256"]
        candidate = bytearray(raw)
        for p, k, _, d, add in t["fields"]:
            assert candidate[p:p+4] == bytes(4) and add == -4
            struct.pack_into("<i", candidate, p, d-dst-p-4)
        assert candidate == body(dst)
    print("Caller", hex(u), "drop", hex(va), "pops", hex(far), hex(near), "guard", hex(guard))

options = (root/"release-options.bin").read_bytes()
assert sha(options) == proof["options_sha256"] and len(options) == 393*3
winners = []
for item in proof["trials"]:
    start = item["offset"]
    raw = options[start:start+393]
    assert sha(raw) == item["sha256"]
    alternate = bytearray(raw)
    for p, k, name, d, add in item["fields"]:
        assert k in (4, 9) and add == -4 and alternate[p:p+4] == bytes(4)
        struct.pack_into("<i", alternate, p, d-0x2cda0b0-p-4)
    assert sha(alternate) == item["linked_sha256"]
    assert sum(a != b for a, b in zip(alternate, body(0x2cda0b0))) == item["differences"]
    if not item["differences"]:
        winners.append((item, raw))
assert sorted(t["differences"] for t in proof["trials"]) == [0, 6, 62]
winner, = winners


files = {}
for name, expected in proof["pins"].items():
    path = Path("research/work-items")/name
    blob = (inputs/path).read_bytes()
    assert sha(blob) == expected
    files[str(path)] = json.loads(blob) if name.endswith(".json") else blob

fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    if r["status"] == "upgrade":
        src, rels = build["source"], build["relocations"]
        raw = files[src["path"]][src["offset"]:src["offset"]+n]
        refs = files[rels["path"]]
        for token in rels["pointer"]:
            refs = refs[token]
        assert sha(raw) == src["body_sha256"] == r["prior_sha256"]
        assert [(f["offset"], f.get("kind", f.get("type")), f["addend"]) for f in refs] == [
            (p, k, add) for p, k, _, d, add in build["fields"]]
    else:
        assert va == 0x2cda0b0
        item, raw = winner
        assert item["symbol"] == build["symbol"] and item["fields"] == build["fields"]
    assert sha(raw) == r["unlinked_sha256"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, key in zip(build["fields"], build["controls"], build["roles"], strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off and k in (4, 9) and add == -4 and trial[p:p+4] == bytes(4)
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if key in fixed:
            assert dest == fixed[key]
        else:
            assert key in ("guard", "pop") and dest == routes[va][key]
            for u, source_row in routes.items():
                if u == va:
                    continue
                origin, pos, alt, alt_sha, failures = next(others)
                assert origin == va and pos == p and alt == source_row[key]
                alternate += control(code, p, alt-va-p-4, alt_sha, failures)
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
    print(r["status"], hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "fields", len(build["fields"]))
expected = (2130, 50, 51, 265)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 105 and next(others, None) is None
for status in ("new", "upgrade"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
