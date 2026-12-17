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
    files[name] = json.loads(blob) if name.endswith(".json") else bytes.fromhex(blob.decode()) if name.endswith(".hex") else blob
dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8+0x163cc8]) if info == 8}
ledger = args.registry.read_bytes()
assert sha(ledger) == proof["registry_sha256"]
old = {r["start"]: r for r in json.loads(ledger)["windows"] if r["target"] == "node115"}

external = {}
for u in (0x47803a0, 0x4780400, 0x4780840, 0x47808f0, 0x4783020, 0x4783080, 0x47831e0, 0x4783390):
    loc = 0x6497390 if u < 0x4781000 else 0x6497590
    external[u] = [loc, 0x64df830, 0x64dffd0]
    assert rows[u]["sysroot_source"] == old[u]["prior_candidate"]["source"]
    assert rows[u]["sysroot_source"]["body_sha256"] == rows[u]["unlinked_sha256"]
for v, p, ptr in [(0x4780350, 59, 0x6497390), (0x47808a0, 59, 0x6497390),
                   (0x47830b0, 86, 0x6497590), (0x4783240, 86, 0x6497590)]:
    assert [parse(v)[p+i][2] for i in (0, 6, 12)] == [ptr, 0x64df830, 0x64dffd0]
    assert struct.unpack_from("<QII", data, ptr-8192+8) == (76, 219, 49)
    assert data[dynamic[ptr]:dynamic[ptr]+76].endswith(b"/library/std/src/sync/once.rs")
assert [dynamic[k] for k in [0x64df830, 0x64dffd0, 0x64df6e8, 0x64e1940]] == [
    0x1680c10, 0x5c9d1a0, 0x141e3a0, 0x1609a70]
external[0x2b415d0] = [0x606b99, 0x606b92]
external[0x2c7bc50] = [0x45a154]
assert data[0x606b92:0x606b92+24] == b"DefaultSplitClientBlocks"
assert data[0x45a154:0x45a158] == b"Live"
assert parse(0x57d1010)[14][2] == parse(0x156f110)[271][2] == 0x45a154
external[0x2b41590] = [0x64df6e8, 0x2a02000, 0x2a02070]
external[0x5aa9050] = [0x64df6e8, 0x4ece230, 0x4ece1f0]
for u, v in [(0x26e2a40, 0x2b41590), (0x2a02770, 0x2b41590), (0x5101070, 0x5aa9050), (0x5966e00, 0x5aa9050)]:
    assert [parse(u)[p][2] for p in (26, 34, 54)] == external[v]
for u, msg, text, printer, err, drop in [
        (0x2b7a0b0, 0x444d6d, b"TcpRead::bincode err: ", 0x2b41590, 0x2ab0780, 0x2ab3d30),
        (0x5ab25f0, 0x43b14b, b"TcpClient::read_bincode_response decode err: ", 0x5aa9050, 0x5a4b8f0, 0x5a4c4c0)]:
    assert data[msg:msg+len(text)+3] == bytes([len(text)])+text+bytes([192, 0])
    external[u] = [0x64e1940, msg, printer, 0x64df4a0, err, drop, 0x63f0a50, 0x64df4c0]
    external[drop] = [0x64df4a0, err]
assert parse(0x2ced620)[18][2] == parse(0x5ab5b50)[18][2] == 0x64e1940
assert set(rows) == set(external)


def section(src, n):
    code = files[src["path"]][src["offset"]:src["offset"]+n]
    assert sha(code) == src["body_sha256"]
    return code


def lookup(info):
    obj = files[info["path"]]
    for item in info["pointer"]:
        obj = obj[item]
    return obj


offset = shifts = count = changed = linked = unlinked = 0
for va, r in rows.items():
    row = old[va]
    n = r["length"]
    assert r["id"] == row["id"] and r["offset"] == offset
    assert (va+n, r["fde"]) == frames[va] and r["end"] == row["end"] == va+n
    code = packed[offset:offset+n]
    assert code == body(va) and sha(code) == r["sha256"] == row["target_body_sha256"]
    prior = section(row["source"], n)
    assert sha(prior) == r["prior_sha256"]
    build, = r["builds"]
    raw = section(build["source"], n)
    assert sha(raw) == r["unlinked_sha256"]
    trial = bytearray(raw)
    relocs = lookup(build["relocations"])
    pending = {x["offset"] for x in lookup(row["relocations"])}
    original = bytearray(raw)
    placed = []
    for ref, field, c, dst in zip(relocs, build["fields"], build["controls"], external[va], strict=True):
        p, k, _, dest, a = field
        off, h, total = c
        assert (ref["offset"], ref["kind"], ref["addend"]) == (p, k, a)
        assert p == off and dst == dest and a == -4 and raw[p:p+4] == bytes(4)
        assert parse(va)[p] == (4, 4 if k == 4 else None, dst)
        value = dst-va-p+a
        struct.pack_into("<i", trial, p, value)
        count += 1
        shifts += control(code, p, value+8, h, total)
        if p not in pending:
            placed.append(field)
            struct.pack_into("<i", original, p, value)
    assert trial == code and original == prior
    assert not placed
    before = sum(x == y for x, y in zip(prior, code))
    initial = sum(x == y for x, y in zip(raw, code))
    assert initial == r["before_raw_equal_bytes"] and before == r["previous_equal_bytes"]
    linked += before
    unlinked += initial
    for i in range(n):
        trial[i] ^= 1
        assert trial != code
        trial[i] ^= 1
    print(r["id"], hex(va), hex(va+n), "raw", initial, "prior", before, "exact", n, "different", 0, sha(code))
    offset += n
for va, p, dst, h, total in proof["alternatives"]:
    changed += control(body(va), p, dst-va-p-4, h, total)
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (1144, 938, 938, 53, 55, 159, 343)
assert offset == len(packed)
print("Fields", count, "prior", 0, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
