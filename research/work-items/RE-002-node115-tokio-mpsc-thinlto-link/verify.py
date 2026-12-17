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
assert len(rows) == 5
pointers = {}
for line in subprocess.check_output(["readelf", "-rW", node]).splitlines():
    if b"R_X86_64_RELATIVE " in line:
        addr, _, kind, value = line.split()
        pointers[int(addr, 16)] = int(value, 16)

evidence = proof["proof"]
pools = evidence["pools"]
for name, path, line, column in (("block", b"/tokio/src/sync/mpsc/block.rs", 361, 36),
                                 ("list", b"/tokio/src/sync/mpsc/list.rs", 416, 45)):
    references = []
    for at, addr in pointers.items():
        if not 0x63f0000 <= at < 0x64d0000:
            continue
        n, i, j = struct.unpack_from("<QII", data, at-8192+8)
        if i == line and j == column and len(path) <= n <= 256 and data[addr:addr+n].endswith(path):
            references.append(at)
    assert sorted(references) == pools[name] and len(references) == 5
for key, name in (("block", "callers"), ("list", "receivers")):
    witnesses = evidence[name]
    for u, q, d in witnesses:
        assert u not in rows and parse(u)[q] == (4, None, d)
    assert [d for _, _, d in witnesses] == pools[key][:3]+pools[key][4:]
print("Block and list witnesses", len(evidence["callers"]), len(evidence["receivers"]))


files = {}
for name, expected in proof["pins"].items():
    path = Path("research/work-items")/name
    blob = (inputs/path).read_bytes()
    assert sha(blob) == expected
    files[str(path)] = json.loads(blob) if name.endswith(".json") else blob

history = proof["history"]
old = inputs/"previous.json"
previous = inputs/"research/work-items/RE-002-node115-thinlto-external-slots-link"
blob = (previous/"linked-code.bin").read_bytes()
doc = (previous/"linked-comparison.json").read_bytes()
assert sha(blob) == history["code"] and sha(doc) == history["report"]
assert sha(old.read_bytes()) == history["registry"]
previous_rows = {r["id"]: r for r in json.loads(old.read_bytes())["windows"] if r["target"] == "node115"}
predecessors = json.loads(doc)["records"]
prior_equal = prior_fields = prior_count = 0
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"] and va in proof["groups"][v["group"]]
    nearest = 4 if va >= evidence['receivers'][-1][0] else 3
    assert nearest == v["index"]
    support = dict(v["support"])
    build, = r["builds"]
    src, rel = build["source"], build["relocations"]
    raw = files[src["path"]][src["offset"]:src["offset"]+n]
    refs = files[rel["path"]]
    for token in rel["pointer"]:
        refs = refs[token]
    assert sha(raw) == r["unlinked_sha256"] == src["body_sha256"]
    record = r["previous"]
    predecessor = previous_rows[r["id"]]
    assert predecessor["source"]["body_sha256"] == record["sha256"]
    previous_code = bytearray(raw)
    if record["index"] is not None:
        item = predecessors[record["index"]]
        assert item["id"] == r["id"] and record["placed"] == item["placed"]
        assert predecessor["prior_candidate"]["source"] == src
        where = item["source_offset"]
        prior_count += 1
        for pos in item["placed"]:
            assert any(f[0] == pos for f in build["fields"])
            previous_code[pos:pos+4] = code[pos:pos+4]
            prior_fields += 1
        assert blob[where:where+n] == previous_code
    else:
        assert not record["placed"] and predecessor["source"] == src
    assert sha(previous_code) == record["sha256"]
    assert sum(a == b for a, b in zip(code, previous_code)) == record["equal_bytes"]
    prior_equal += record["equal_bytes"]
    decoded = parse(va)
    trial = bytearray(raw)
    for field, c, ref in zip(build["fields"], build["controls"], refs, strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert p == off == ref["offset"] and k == ref.get("kind", ref.get("type"))
        assert k in (2, 4, 9, 22) and name is None and add == ref["addend"] == -4
        assert k in (2, 4, 9)
        assert decoded[p] == (4, 4 if k == 4 else None, dest)
        if k == 2 and "Sender" not in v["group"]:
            pool = pools["list" if "Rx" in v["group"] else "block"]
            assert dest == pool[nearest]
            for other in pool:
                if other != dest:
                    start, pos, alt, trial_hash, changed = next(others)
                    assert start == va and alt == other and p == pos
                    alternate += control(code, p, alt-va-p-4, trial_hash, changed)
        else:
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
expected = (2306, 19, 21, 60)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 20 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
assert (prior_count, prior_fields, prior_equal) == (5, 14, 2289)
print("Partial predecessors", prior_count, "prior fields confirmed", prior_fields, "prior equal bytes", prior_equal)
