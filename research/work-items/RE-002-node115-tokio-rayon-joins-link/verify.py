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
facts = proof["proof"]
assert len(rows) == len(facts["workers"]) == 7


def follow(v, *slots):
    for q in slots:
        assert v not in rows
        width, kind, v = parse(v)[q]
        assert width == 4 and kind in (4, None)
    return v


def disp(u, at, mnemonic, index):
    i = next(i for i in decoder.disasm(body(u), u) if i.address-u == at)
    assert i.mnemonic == mnemonic and i.operands[index].type == X86_OP_MEM
    return i.operands[index].mem.disp


pool = {}
for u, v, path in facts["workers"]:
    if len(body(v)) == 1212:
        job_slot, call, finish, back, local, first, matches = path
        assert follow(u, 83) == v
        wrapper = follow(u, 209)
        outer = follow(wrapper, 168, 160)
        job_va, caller, helper = [follow(outer, q) for q in (job_slot, call, finish)]
        assert follow(caller, back) == u
        unwind = follow(wrapper, 482, local)
        leaf = unwind if first is None else follow(unwind, first)
        release, = {a for a, b in matches}
        assert all(parse(a)[b] == (4, 4, leaf) for a, b in matches)
        state = disp(v, 113, "mov", 0) - disp(v, 1173, "lea", 1)
        assert state == 64 == disp(release, 8 if len(body(release)) == 252 else 5, "mov", 1)
        pool[v] = {255: job_va, 452: caller, 896: helper, 1164: unwind, 1179: release, 1194: unwind}
    else:
        job_slot, call, back = path
        assert len(body(v)) == 943
        assert follow(u, 158, 120, 112) == v == follow(u, 181, 140, 113)
        outer = follow(u, 31)
        assert follow(u, 86) == outer and follow(outer, back) == u
        job_va, caller = follow(outer, job_slot), follow(outer, call)
        helper = follow(caller, 72)
        assert follow(job_va, 85) == helper
        state = disp(v, 87, "mov", 0) - disp(v, 919, "lea", 1)
        candidates = []
        for w in frames:
            if not 0x5630000 <= w < 0x5640000:
                continue
            for i in decoder.disasm(body(w)[:18], w):
                if (i.mnemonic == "cmp" and i.operands[0].type == X86_OP_MEM
                        and i.reg_name(i.operands[0].mem.base) == "rdi" and i.operands[0].mem.disp == state
                        and i.operands[1].type == X86_OP_IMM and i.operands[1].imm == 2):
                    candidates.append(w)
        release, = candidates
        assert state == 48 == disp(release, 5, "cmp", 0)
        other = follow(0x544a960, 925)
        assert disp(other, 5, "cmp", 0) == disp(0x544a960, 96, "mov", 0)-disp(0x544a960, 919, "lea", 1)
        pool[v] = {229: job_va, 408: helper, 723: caller, 925: release}
assert set(pool) == set(rows)
fields = shifts = alternate = corrupt = offset = 0
others = iter(proof["alternatives"])
for r, v in zip(proof["records"], proof["predictions"], strict=True):
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    assert va == v["start"]
    derived = pool[va]
    swaps = []
    for p, dst in derived.items():
        options = {x[p] for x in pool.values() if p in x}
        if p == 925:
            options.add(follow(0x544a960, p))
        swaps.extend((p, choice) for choice in sorted(options) if choice != dst)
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
        assert k in (2, 4, 9, 22, 23) and name is None and add == ref["addend"]

        if p in support:
            assert not set(rows).intersection(u for u, q in support[p])
        if k == 22:
            assert add == -4 and dest < 0 and {struct.unpack_from("<i", body(u), q)[0] for u, q in support[p]} == {dest}
            after = {"488b05": "48c7c0", "48033d": "488dbf", "4c8b3d": "49c7c7"}[raw[p-3:p].hex()]
            trial[p-3:p] = bytes.fromhex(after)
            ins, = decoder.disasm(code[p-3:p+4], va+p-3)
            assert dest == (ins.operands[1].mem.disp if ins.mnemonic == "lea" else ins.operands[1].imm)
            value = dest
        elif k == 23:
            assert add in (0, 8) and dest == -1120
            value = dest+add
            assert {parse(u)[q] for u, q in support[p]} == {decoded[p]} == {(4, 23, value)}
        else:
            assert add in (-4, 4) and decoded[p] == (4, 4 if k == 4 else None, dest+add+4)
            if p in support:
                assert {parse(u)[q][2] for u, q in support[p]} == {dest}
            else:
                assert derived[p] == dest
            value = dest-va-p+add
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
expected = (7408, 188, 189, 149)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 76 and next(others, None) is None
for status in ("upgrade",):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
