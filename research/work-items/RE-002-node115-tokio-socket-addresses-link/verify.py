"""Check complete FDEs, disjoint predictions, instructions and corruptions."""
from hashlib import sha256
from functools import cache
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile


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

local, peer = 0x5c8b650, 0x5c8b7a0
common = [0x64dffc8, 0x64c3c88, 0x949f30, 0x64c3c58, 0x64df730, 0x949f64, 0x64c3c70, 0x64df730]
external = {local: [0x64ec880]+common, peer: [0x64ec888]+common}
assert external.keys() == rows.keys()
prior_fields = {peer: [163, 262, 288, 295, 306, 313, 320, 331]}
assert dynamic[0x64df730] == 0x1680e60
assert [parse(0x5ca9f00)[p][2] for p in (39, 264, 271, 289, 296)] == [common[i] for i in (1, 2, 3, 5, 6)]
for v, p, u in [(0x2e6b8b0, 185, local), (0x2e6ba40, 1657, local), (0x4784e20, 23, peer), (0x1708b50, 49, peer)]:
    assert v not in rows and parse(v)[p][2] == u
listing = subprocess.check_output(["readelf", "-Wr", node], text=True)
imports = {"getsockname": 0x64ec880, "getpeername": 0x64ec888, "__errno_location": 0x64dffc8}
for name, addr in imports.items():
    entry, = [line for line in listing.splitlines() if "GLOB_DAT" in line and " "+name+"@GLIBC_2.2.5 " in line]
    assert int(entry.split()[0], 16) == addr and "R_X86_64_GLOB_DAT" in entry

witnesses = proof["witnesses"]
archive = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"],
                                      text=True).strip())/witnesses["archive"]
obj = subprocess.check_output(["ar", "p", archive, witnesses["member"]])
assert sha(obj) == witnesses["member_sha256"] == "ed7c4fbd4b8f6874e87861bbd8c887d53a71384bad51eb78e2e0bc157ff9e87b"
assert sha(archive.read_bytes()) == witnesses["archive_sha256"]
with tempfile.TemporaryDirectory() as tmp:
    member = Path(tmp)/"std.o"
    member.write_bytes(obj)
    for u, suffix, name in [(local, "11socket_addr", "getsockname"), (peer, "9peer_addr", "getpeername")]:
        b, = rows[u]["builds"]
        assert b["symbol"].endswith("9TcpStream"+suffix)
        method = ".text."+b["symbol"]
        rawfile = Path(tmp)/f"{u:x}.bin"
        subprocess.run(["objcopy", "--dump-section", f"{method}={rawfile}", member, Path(tmp)/f"{u:x}.o"],
                       check=True)
        assert len(rawfile.read_bytes()) == 335 and sha(rawfile.read_bytes()) == rows[u]["unlinked_sha256"]
        contents = subprocess.check_output(["objdump", "-r", "-j", method, member], text=True)
        for p, k, label, _, _ in b["fields"]:
            reloc, = [ln for ln in contents.splitlines() if ln.startswith(f"{p:016x} ")]
            assert reloc.split()[2].split("-0x")[0] == label
            assert reloc.split()[1] == {9: "R_X86_64_GOTPCREL", 2: "R_X86_64_PC32"}[k]
        assert b["fields"][0][2] == name
        shim = subprocess.check_output(["objdump", "-r", "-j", ".text."+b["caller"], member], text=True)
        assert method+"-0x" in shim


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
    if va in prior_fields:
        assert r["prior_fields"] == placed and [x[0] for x in placed] == prior_fields[va]
        assert r["prior_source"] == row["source"]
        rejection = bytearray(code)
        struct.pack_into("<i", rejection, 80, external[local][0]-va-84)
        src, = [name for name in files if name.endswith("/rejected.bin")]
        j = witnesses["rejected"]["source_offset"]
        assert rejection == files[src][j:j+n] and sha(rejection) == witnesses["rejected"]["sha256"]
        assert [p for p in range(n) if rejection[p] != code[p]] == [80]
    else:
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
assert (offset, unlinked, linked, count, shifts, len(proof["alternatives"]), changed) == (670, 612, 638, 18, 18, 40, 80)
assert offset == len(packed)
print("Fields", count, "prior", 8, "shifted", shifts, "alternatives", len(proof["alternatives"]), changed)
print("Single-bit failures", offset)
