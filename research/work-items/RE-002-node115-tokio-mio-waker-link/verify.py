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
source = (root/"unlinked-code.bin").read_bytes()
assert len(source) == 192 and sha(source) == proof["source_sha256"]
spec = proof["compiler"]
tables = sorted(table for va, table, h in spec["tables"])
kinds = sorted(u for u, table, h in spec["tables"])
assert len(tables) == len(set(kinds)) == 9
for u, table, h in spec["tables"]:
    assert len(body(u)) == 192
    assert parse(u)[8] == (4, None, table) and parse(u)[44] == (4, None, table+16)
    content = data[table:table+504]
    assert sha(content) == h
    entries = [i.address-u for i in decoder.disasm(body(u), u)]
    for i, ((x,), a) in enumerate(zip(struct.iter_unpack("<i", content), spec["addends"], strict=True)):
        target = table+4*i+x-u
        assert target == a and target-(4*i if i < 4 else 4*i-16) in entries
assert len(set(kinds)-set(rows)) == 4
assert len(rows) == 10
print("Complete jump tables", len(tables), "entries", len(tables)*126)
extern = {}
for line in subprocess.check_output(["readelf", "-Wr", str(node)], text=True).splitlines():
    cols = line.split()
    if len(cols) >= 5 and cols[2] == "R_X86_64_GLOB_DAT":
        extern[cols[4].split("@")[0]] = int(cols[0], 16)
roles = {
    0x475aea0: ["write", "__errno_location", 0x475ade0, "read", 0x475ade0, 0x475af80, 0x475aea0,
                0x475af80, 0x475af80, 0x475af80, 0x63f0a50, 0x64df4c0],
    0x475b050: ["accept4", "__errno_location", "close"],
    0x475b160: ["socketpair", "__errno_location", 0x458e10, 0x6496020, 0x64df770,
                0x458e10, 0x6496020, 0x64df770, "close", 0x63f0a50],
    0x475b2e0: ["socket", "__errno_location", "connect", "__errno_location", 0x475b210, "close", "close", 0x63f0a50],
    0x475b3f0: ["socket", "setsockopt", "__errno_location", "bind", "listen", "__errno_location", "close"],
}
assert dynamic[0x64df770] == 0x1680bd0 and dynamic[0x64df4c0] == 0x1680cab
assert data[0x458e10:0x458e18] == b"fd != -1" and dynamic[0x6496020] == 0x43d19d
assert data[0x43d19d:0x43d19d+85].endswith(b"/library/std/src/os/unix/net/stream.rs")
assert struct.unpack_from("<QII", data, 0x6496020-8192+8) == (85, 707, 61)
offset = fields = shifts = alternate = corrupt = 0
others = iter(proof["alternatives"])
for r in proof["records"]:
    va, end, n = r["start"], r["end"], r["length"]
    assert frames[va] == (end, r["fde"]) and offset == r["offset"] and end-va == n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    offset += n
    build, = r["builds"]
    if va in old:
        row = old[va]
        src = row["source"]
        previous = files[src["path"]][src["offset"]:src["offset"]+n]
        assert sha(previous) == src["body_sha256"] == r["prior_sha256"]
        assert r["status"] == "upgrade" and r["id"] == row["id"]
        src = build["source"]
        raw = files[src["path"]][src["offset"]:src["offset"]+n]
        pos = build["relocations"]
        rel = files[pos["path"]]
        for token in pos["pointer"]:
            rel = rel[token]
        refs = [[x["offset"], x["kind"], x["addend"]] for x in rel]
        destinations = [extern[x] if isinstance(x, str) else x for x in roles[va]]
        if va == 0x475aea0:
            assert [p for p, *_ in r["prior_fields"]] == [38, 54, 106, 211, 217]
            copy = bytearray(raw)
            for p, _, _, dest, a in r["prior_fields"]:
                assert a == -4
                copy[p:p+4] = code[p:p+4]
                assert dest == pc(va+p)
            assert previous == copy and sum(a == b for a, b in zip(previous, code)) == 205
        else:
            assert previous == raw
        if va == 0x475b050:
            earlier = r["earlier_negative"]
            assert earlier == row["prior_candidate"]
            assert len(files[earlier["source"]["path"]]) == 239
    else:
        assert r["status"] == "new" and va in kinds
        raw, refs = source, spec["refs"]
        destinations = [pc(va+8), pc(va+44)-16]
    assert sha(raw) == r["unlinked_sha256"]
    trial = bytearray(raw)
    decoded = parse(va)
    for field, c, ref, dst in zip(build["fields"], build["controls"], refs, destinations, strict=True):
        p, k, name, dest, add = field
        off, h, count = c
        assert ref == [p, k, add] and p == off and dst == dest and name is None
        assert decoded[p] == (4, 4 if k == 4 else None, dst+add+4)
        value = dest-va-p+add
        struct.pack_into("<i", trial, p, value)
        fields += 1
        shifts += control(code, p, value+8, h, count)
        pool = tables if n == 192 else kinds if dst in kinds else [0x475af80, 0x475b210] if dst in (0x475af80, 0x475b210) else []
        for other in pool:
            if other == dest:
                continue
            start, pos, alt, h, count = next(others)
            assert start == va and p == pos and other == alt
            alternate += control(code, pos, other-va-pos+add, h, count)
    assert trial == code
    assert sum(a == b for a, b in zip(raw, code)) == r["before_raw_equal_bytes"]
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
        corrupt += 1
    print(r["status"], hex(va), hex(end), r["before_raw_equal_bytes"], "to", n, "fields", len(build["fields"]))
expected = (2192, 50, 50, 342)
assert len(packed) == offset == corrupt
assert (offset, fields, shifts, alternate) == expected
assert len(proof["alternatives"]) == 101 and next(others, None) is None
for status in ("upgrade", "new"):
    group = [r for r in rows.values() if r["status"] == status]
    print(status, len(group), "unlinked", sum(r["before_raw_equal_bytes"] for r in group),
          "linked", sum(r["length"] for r in group), "different", 0)
print("Shifted fields", fields, "changed bytes", shifts, "alternatives", len(proof["alternatives"]), "changed bytes", alternate)
print("Single-bit failures", corrupt)
