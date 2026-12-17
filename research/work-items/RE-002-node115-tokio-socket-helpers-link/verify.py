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

def section(obj, number, symbol):
    assert obj[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", obj, 16) == (1, 62)
    table, = struct.unpack_from("<Q", obj, 40)
    step, count, names = struct.unpack_from("<HHH", obj, 58)
    assert step == 64
    headers = [struct.unpack_from("<IIQQQQIIQQ", obj, table+step*i) for i in range(count)]

    def read(i):
        a, n = headers[i][4:6]
        return obj[a:a+n]

    names = read(names)
    name = names[headers[number][0]:].split(bytes(1), 1)[0]
    assert name == b".text."+symbol.encode() and headers[number][2] & 4
    rel, = [i for i, h in enumerate(headers) if h[1] == 4 and h[7] == number]
    assert headers[rel][-1] == 24
    refs = [(p, info & 0xffffffff, add) for p, info, add in struct.iter_unpack("<QQq", read(rel))]
    return read(number), refs

external = {}
panic, unwind, close = 0x64df4c0, 0x63f0a50, 0x64dfe78
assert [dynamic[k] for k in (panic, 0x64df770)] == [0x1680cab, 0x1680bd0]
for u, sibling, event, reg in [(0x15ae1e0, 0x15ac390, 0x14cea00, 0x15aca90),
                               (0x174fda0, 0x174e7e0, 0x16fbe00, 0x174eca0),
                               (0x2ac8b40, 0x2ab8760, 0x26ead80, 0x2abbe70)]:
    assert [parse(sibling)[p][2] for p in (8, 22, 37, 54, 62, 70, 76)] == [
        event, close, reg, close, reg, unwind, panic]
    external[u] = [event, close, reg, close, close, reg, unwind, panic]
for u, dereg, err, reg in [(0x16f3e80, 0x172cfc0, 0x16f33c0, 0x16f4080),
                           (0x26b65c0, 0x2a00a30, 0x26ae520, 0x26b35d0),
                           (0x2e6b220, 0x2e74160, 0x2e6b0c0, 0x2e6b3c0),
                           (0x2e6b2f0, 0x2e74160, 0x2e6b0c0, 0x2e6b3c0)]:
    assert [parse(reg)[p][2] for p in (9, 33, 50, 80, 127, 135, 141)] == [
        0x64dfe30, 0x64dfdc8, 0x64dfdb8, 0x64dfe38, 0x64dfe38, unwind, panic]
    external[u] = [dereg, err, close, close, reg, 0x94ca03, 0x64c6678, 0x64df770,
                   close, close, reg, unwind, panic]
for u in (0x16fbe00, 0x26ead80):
    assert [parse(u)[p][2] for p in (104, 111, 122)] == [0x94ca03, 0x64c6678, 0x64df770]
assert parse(0x2e6ba40)[181][2] == 0x2e6b0c0
assert set(rows) == set(external)

offset = shifts = count = changed = unlinked = 0
for va, r in rows.items():
    n = r["length"]
    assert not any(u < r["end"] and q["end"] > va for u, q in old.items())
    assert r["offset"] == offset and r["status"] == "new"
    assert (va+n, r["fde"]) == frames[va] and r["end"] == va+n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"]
    build, = r["builds"]
    raw, relocs = section(files[build["unit"]], build["section_index"], build["symbol"])
    assert len(raw) == n and sha(raw) == r["unlinked_sha256"]
    trial = bytearray(raw)
    for ref, field, c, dst in zip(relocs, build["fields"], build["controls"], external[va], strict=True):
        p, k, _, dest, a = field
        off, h, total = c
        assert ref == (p, k, a)
        assert p == off and dst == dest and a == -4 and raw[p:p+4] == bytes(4)
        assert parse(va)[p] == (4, 4 if k == 4 else None, dst)
        value = dst-va-p+a
        struct.pack_into("<i", trial, p, value)
        count += 1
        shifts += control(code, p, value+8, h, total)
    assert trial == code
    initial = sum(x == y for x, y in zip(raw, code))
    assert initial == r["before_raw_equal_bytes"]
    unlinked += initial
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
    print(r["id"], hex(va), hex(va+n), "raw", initial, "exact", n, "different", 0, sha(code))
    offset += n
for va, p, dst, h, total in proof["alternatives"]:
    changed += control(body(va), p, dst-va-p-4, h, total)
assert (offset, unlinked, count, shifts, len(proof["alternatives"]), changed) == (1160, 882, 76, 81, 794, 2879)
assert offset == len(packed)
print("Fields", count, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
