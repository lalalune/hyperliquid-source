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
inputs = parser.parse_args().input_root
root = Path(__file__).resolve().parent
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
assert len(rows) == 42
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        pointers[int(addr, 16)] = int(value, 16)

evidence = proof["proof"]
m = evidence["messages"]
sites = evidence["locations"]
bounds = evidence["bounds"]
assert len(m) == len(sites) == len(bounds) == 7
for text, loc in zip(m, sites, strict=True):
    assert data[text:text+34] == b"JoinHandle polled after completion"
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/task/core.rs"
    assert data[pointers[loc]:pointers[loc]+len(path)] == path
    assert data[loc-8192+8:loc-8192+24] == struct.pack("<QII", len(path), 427, 22)
assert pc(0x5cdb4c0+218) == m[-1] and pc(0x5cdb4c0+225) == sites[-1]
assert pc(0x5cdb4c0+317) == evidence["unwind"] == 0x63f0a50
assert pc(0x63f0a50+2) == evidence["slot"] == 0x64ee178
print("Message and location pairs", len(m), "unwind", hex(evidence["unwind"]))


def resolve(va):
    if frames[va][0] == va+5 and body(va)[0] == 0xe9:
        return pc(va+1)
    return va


def direct(va):
    v = resolve(va)
    assert v not in rows
    return [dest for size, kind, dest in parse(v).values() if kind == 4 and dest in frames and dest != v]


seen = 0
offsets = dict(evidence["layouts"])
assert offsets == {42: 15, 47: 15, 169: 111, 175: 117}
support = set()
for v, entries in evidence["callbacks"].items():
    for e in entries:
        seen += 1
        table = [pointers[e["table"]+i*8] for i in range(7)]
        assert table == e["methods"] and resolve(table[3]) == int(v)
        assert resolve(table[4]) == e["join"] and resolve(table[5]) == e["abort"]
        assert direct(e["abort"]) == [e["drop"]]
        assert direct(e["drop"]) == [e["raw"], e["state"], e["trailer"]]
        if e["raw"] == e["state"]:
            assert e["output"] == e["raw"]
            continue
        n = len(body(e["state"]))
        assert [x for x in direct(e["join"]) if x != e["drop"]][0] == e["harness"]
        a, b = e["pair"]
        assert direct(e["harness"])[:2] == [a, b]
        for q in e["jumps"]:
            assert q == offsets[n] and body(b)[q] == 0xe9 and pc(b+q+1) == a
            support.add((n, q))
        for u, i in e["candidates"]:
            assert len(body(u)) == n and body(u)[i] == 0xe9 and pc(u+i+1) == e["raw"]
        assert [u for u, i in e["candidates"] if i == offsets[n]] == [e["output"]]
assert support == set(offsets.items()) and seen == 128
print("Verified task tables", seen, "layout pairs", len(support))
files = {}
for name, expected in proof["pins"].items():
    path = Path("research/work-items")/name
    blob = (inputs/path).read_bytes()
    assert sha(blob) == expected
    files[str(path)] = json.loads(blob) if name.endswith(".json") else blob

fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"] and bounds[v["group"]] <= va < bounds[v["group"]+1]
    peers = v["peers"]
    assert peers and all(rows[x]["end"] <= va or end <= x for x in peers)
    for p, destination in v["rejected"]:
        start, pos, alt, h, count = next(others)
        assert start == va and destination == alt and pos == p
        alternate += control(code, p, alt-va-p-4, h, count)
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
        j = build["fields"].index(field)
        if k == 9:
            peer_fields = [rows[x]["builds"][0]["fields"][j] for x in peers]
            assert all(f[1] == 9 for f in peer_fields)
            assert {pc(x+f[0]) for x, f in zip(peers, peer_fields, strict=True)} == {dest}
        elif k == 2:
            literals = [f[0] for f in build["fields"] if f[1] == 2]
            assert dest == (m if p == literals[0] else sites)[v["group"]]
        elif p == n-18:
            assert {e["output"] for e in evidence["callbacks"][str(va)]} == {dest}
        elif p in (99, 109):
            assert {e["raw"] for e in evidence["callbacks"][str(va)]} == {dest}
        else:
            assert dest == evidence["unwind"]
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
assert len(packed) == offset == corrupt == 15529
assert (fields, shifts, alternate) == (439, 461, 1675)
assert len(proof["alternatives"]) == 525 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
