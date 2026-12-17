"""Run from repository root. Compile only pinned public inputs, never run the node."""
import csv
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
ROOT = Path("research/work-items")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    16: "dcdb4c7013139a150f9fc55d123186dbfaba0d912817466282c73ac49e71fb45",
    17: "c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe",
}
BASE = 0x1615c90
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(data):
    return sha256(data).hexdigest()


def load(name):
    return json.loads((ROOT / name).read_text())


def build(v, tmp):
    name = f"blst-0.3.{v}"
    archive = Path("work/blst") / (name + ".crate")
    assert digest(archive.read_bytes()) == PINS[v]
    with tarfile.open(archive) as package:
        package.extractall(tmp, filter="data")
    src = tmp / name
    env = dict(os.environ, RUSTFLAGS="-C overflow-checks=yes")
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--offline",
                    "--release", "-j2", "--target-dir", "target"], cwd=src, env=env, check=True)
    lib = src / "target/release/libblst.rlib"
    found = []
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if member.endswith(".rcgu.o"):
            obj = ELFFile(BytesIO(subprocess.check_output(["ar", "p", lib, member])))
            for sec in obj.iter_sections():
                if sec.name.startswith(".text._ZN4blst9breakdown"):
                    found.append((obj, sec))
    (obj, sec), = found
    rels = list(obj.get_section_by_name(".rela" + sec.name).iter_relocations())
    print(name, "lock", digest((src / "Cargo.lock").read_bytes()),
          "bytes", len(sec.data()), "relocs", len(rels), "raw", digest(sec.data()))
    return obj, sec.data(), rels


def va(addr, n):
    off, = node.address_offsets(addr, n)
    return data[off:off+n]


def frame(start):
    row = index[start]
    f = int(row["fde_va"], 16)
    size, back, delta, length = struct.unpack("<IIiI", va(f, 16))
    assert size >= 12 and f + 4 - back == int(row["cie_va"], 16)
    assert f + 8 + delta == start and start + length == int(row["end_va"], 16)
    body = va(start, length)
    ins = list(MD.disasm(body, start))
    assert sum(i.size for i in ins) == length
    starts = {i.address for i in ins}
    jumps = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    for i in jumps:
        if i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < start + length:
                assert dest in starts
            else:
                assert start != BASE
        else:
            assert start != BASE
    print(f"FDE {f:x} {start:x}+{length} ins={len(ins)} branches={len(jumps)}")
    return body, ins


def rip(i):
    m, = [op.mem for op in i.operands if op.type == cs.CS_OP_MEM]
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


def location(sym):
    sec = obj.get_section(sym["st_shndx"])
    rel, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
    assert (rel["r_offset"], rel["r_info_type"]) == (0, 1)
    path = symbols.get_symbol(rel["r_info_sym"])
    start = path["st_value"] + rel["r_addend"]
    length, line, col = struct.unpack_from("<QII", sec.data(), sym["st_value"] + 8)
    assert obj.get_section(path["st_shndx"]).data()[start:start+length] == b"src/pippenger.rs"
    return line, col


def panic_slot(entry, msg):
    _, code = frame(entry)
    lea, = [i for i in code if i.mnemonic == "lea"]
    assert lea.op_str.startswith("rdi,") and va(rip(lea), len(msg)) == msg
    assert any(i.mnemonic == "mov" and i.op_str == f"esi, {2*len(msg)+1:#x}" for i in code)
    got = node.get_section_by_name(".got")
    slot, = [a for a, d in relative.items() if d == entry and
             got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]]
    print(f"{slot:x} -> {entry:x}", msg.decode())
    return slot


def compare(candidate):
    if candidate != target:
        raise ValueError(f"mismatch at +{next(i for i in range(len(target)) if candidate[i] != target[i]):#x}")


data = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(data) == SHA
node = ELFFile(BytesIO(data))
print("RE-002 #3929 Linux x86-64 #115", SHA)
print("python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
for cmd in (["rustc", "+1.95.0", "-V"], ["cargo", "+1.95.0", "-V"], ["ar", "--version"]):
    print(subprocess.check_output(cmd, text=True).splitlines()[0])
with open("work/index/node-115-fde.tsv") as fp:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(fp, delimiter="\t")}
relative = {a: d for a, kind, d in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
            if kind == 8}
inventory = load("RE-002-node115-vendor-inventory/inventory.json")
vendor, = [r for r in inventory["vendored"] if r["directory"] == "blst"]
fact, = [r for r in load("RE-002-build-provenance/provenance-115.json")["facts"]
         if r["key"] == "crate.z_vendor_dir" and r["value"]["dir"] == "blst"]
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/blst/"
assert data.count(prefix) == fact["evidence"]["occurrences"] == 2
assert data.index(prefix) + prefix.index(b"z_vendor/") == int(fact["evidence"]["file_offset"], 16)
locations = {}
for file in vendor["source_files"]:
    path = prefix + file.encode()
    addr = data.index(path)
    assert va(addr, len(path)) == path
    for slot, dest in relative.items():
        if dest == addr:
            n, line, col = struct.unpack("<QII", va(slot+8, 16))
            assert n == len(path) and (file, line, col) not in locations
            locations[file, line, col] = slot
    print(hex(addr), file, sorted(k[1:] for k in locations if k[0] == file))

target, code = frame(BASE)
old = load("RE-002-node115-vendor-overflow-census/census.json")["records"][21]
assert old["start"] == BASE and old["target_body_sha256"] == digest(target)
with tempfile.TemporaryDirectory(dir="work/blst") as directory:
    _, other, _ = build(16, Path(directory))
    obj, raw, rels = build(17, Path(directory))
assert len(other) != len(target) and digest(raw) == old["source_body_sha256"]
assert len(raw) == len(target) == 654 and len(rels) == 14
symbols = obj.get_section_by_name(".symtab")
slots = {
    "sub_overflow": panic_slot(0x1681e40, b"attempt to subtract with overflow"),
    "mul_overflow": panic_slot(0x1681dc0, b"attempt to multiply with overflow"),
    "div_by_zero": panic_slot(0x1681d60, b"attempt to divide by zero"),
}
linked = bytearray(raw)
for rel, prior in zip(rels, old["relocations"], strict=True):
    off, kind, add = (rel[k] for k in ("r_offset", "r_info_type", "r_addend"))
    assert prior == dict(offset=off, kind=kind, width=4, addend=add)
    assert add == -4 and raw[off:off+4] == bytes(4)
    sym = symbols.get_symbol(rel["r_info_sym"])
    if kind == 2:
        key = location(sym)
        dest = locations["src/pippenger.rs", *key]
    else:
        assert kind == 9
        key, = [k for k in slots if sym.name.endswith("panic_const_" + k)]
        dest = slots[key]
    struct.pack_into("<i", linked, off, dest + add - (BASE + off))
    print(f"+{off:03x} type={kind} {key} -> {dest:x} {linked[off:off+4].hex()}")
compare(linked)
Path("work/blst/breakdown.bin").write_bytes(linked)
print("raw equal", sum(a == b for a, b in zip(raw, target)), "linked equal", len(linked), digest(linked))
bad = linked.copy()
bad[rels[1]["r_offset"]] ^= 1
try:
    compare(bad)
except ValueError as err:
    print("corrupt GOT displacement rejected", err)
else:
    raise AssertionError("accepted corruption")

server = load("RE-002-node115-blst-server-link/linked-comparison.json")
assert server["archive_sha256"] == PINS[17] and server["target_sha256"] == SHA
for group, start, site in [(1, 0x1616e90, 0x1616fd6), (2, 0x1618070, 0x16181b9)]:
    _, ins = frame(start)
    calls = [i for i in ins if i.mnemonic == "call"]
    assert [i.address for i in calls if i.operands[0].type == cs.CS_OP_IMM
            and i.operands[0].imm == BASE] == [site]
    pos = next(j for j, i in enumerate(ins) if i.address == site)
    for i in ins[pos-13:pos+1]:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    for suffix, count in [("_scratch_sizeof", 2), ("", 1)]:
        name = f"blst_p{group}s_mult_pippenger" + suffix
        rec, = [r for r in server["records"] if r["symbol"] == name]
        body, _ = frame(rec["start"])
        assert digest(body) == rec["sha256"]
        edges = [(i.address, rip(i)) for i in calls if i.operands[0].type == cs.CS_OP_MEM
                 and i.operands[0].mem.base == cs.x86.X86_REG_RIP and relative.get(rip(i)) == rec["start"]]
        assert len(edges) == count
        for addr, slot in edges:
            print(f"{addr:x} -> {slot:x} -> {rec['start']:x} {name}")
