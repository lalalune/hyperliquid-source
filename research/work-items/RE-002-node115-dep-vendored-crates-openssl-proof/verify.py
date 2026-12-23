"""Replay the Wave 3 native_tls CGU with the measured formatter held out."""
from pathlib import Path
import hashlib
import io
import json
import platform
import re
import struct
import sys
import tomllib

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
WAVE = WORK / "RE-002-node115-zforks-wave3-byte-matches"
PEER = WORK / "RE-002-i3929-zforks-vendor-peer-relocations"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x475c0d0
SIZE = 218
OFFSETS = [31, 60, 67, 74, 100, 107, 173, 194]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def only(items):
    item, = items
    return item


def place(body, destinations):
    out = bytearray(body)
    for offset, dest in zip(OFFSETS, destinations, strict=True):
        struct.pack_into("<i", out, offset, dest - (START + offset + 4))
    return bytes(out)


def equal(a, b):
    return sum(x == y for x, y in zip(a, b, strict=True))


def compare(candidate, target):
    check(candidate == target, "raw FDE mismatch")


print("Python", platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
data = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(data) == SHA, "node digest")
elf = ELFFile(io.BytesIO(data))
print("node115", SHA)
inventory = json.loads((WORK / "RE-002-node115-vendor-inventory/inventory.json").read_text())
vendor = only(v for v in inventory["vendored"] if v["directory"] == "openssl")
facts = json.loads((WORK / "RE-002-build-provenance/provenance-115.json").read_text())
fact = only(f for f in facts["facts"] if f["value"] == {"dir": "openssl", "version_in_path": None})
ro = elf.get_section_by_name(".rodata")
strings = ro.data()
paths = {m.start() + ro["sh_offset"]: m[1].decode() for m in
         re.finditer(rb"z_vendor/openssl/([^\0]+)\0", strings)}
check(facts["sha256"] == SHA and vendor["version_in_path"] is None and
      sorted(paths.values()) == vendor["source_files"] and
      len(paths) == fact["evidence"]["occurrences"] and
      min(paths) == int(fact["evidence"]["file_offset"], 16), "vendor facts")
print("file offsets", {hex(k): v for k, v in paths.items()})
lock = tomllib.loads((WAVE / "w3_net_async/Cargo.lock").read_text())
for name, version in [("openssl", "0.10.73"), ("openssl-sys", "0.9.118"), ("native-tls", "0.2.14")]:
    pkg = only(p for p in lock["package"] if p["name"] == name)
    check(pkg["version"] == version, name)
    print("Wave3", name, version, pkg["checksum"])

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
frames = elf.get_section_by_name(".eh_frame")
cie = 0xca6ed8
check(b"zR\0" in data[cie:cie+16] and b"\x01\x1b" in data[cie:cie+24], "pcrel sdata4")


def read(va, size):
    pos = only(elf.address_offsets(va, size))
    return data[pos:pos+size]


def decode(addr, size, fde):
    check(frames["sh_addr"] <= fde < frames["sh_addr"] + frames["sh_size"], "frame")
    length, back, delta, span = struct.unpack("<IIiI", read(fde, 16))
    check(length >= 12 and fde + 4 - back == cie and
          (fde + 8 + delta, span) == (addr, size), "FDE range")
    body = read(addr, size)
    ins = {i.address: i for i in md.disasm(body, addr)}
    check(sum(i.size for i in ins.values()) == size, "decode")
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
            check(i.operands[0].imm in ins, "branch boundary")
    return ins


def rip(i):
    mem = only(o.mem for o in i.operands if o.type == cs.x86.X86_OP_MEM)
    check(mem.base == cs.x86.X86_REG_RIP, "RIP operand")
    return i.address + i.size + mem.disp


rel = {a: dest for a, info, dest in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if info == 8}
caller = decode(0x475bee0, 468, 0xefebc8)
base = rip(caller[0x475bfec])
check(caller[0x475bfec].op_str.startswith("r8,") and
      read(rip(caller[0x475bfe5]), 3) == b"Ssl" and
      caller[0x475c003].mnemonic == "call" and rel[base + 24] == START, "Ssl dispatch")
check(rip(caller[0x475bfda]) == base + 32, "second argument table")
code, cause = base + 64, base + 96
for table, size, align in [(base, 32, 8), (base+32, 8, 8), (code, 4, 4), (cause, 8, 8)]:
    check(struct.unpack("<QQ", read(table+8, 16)) == (size, align), "vtable layout")
    print("table", hex(table), size, align, "fmt", hex(rel[table+24]))
code_fmt = decode(rel[code+24], 293, 0xefec58)
cause_fmt = decode(rel[cause+24], 349, 0xefeae8)
inner = decode(0x475b530, 516, 0xefe9ec)
label = rip(code_fmt[0x475c1d0])
check(code_fmt[0x475c1d7].operands[1].imm == 9 and
      read(label-10, 21) == b"ErrorcauseErrorCodeIo" and
      strings.count(b"ErrorcauseErrorCodeIo") == 1, "local labels")
check([read(rip(cause_fmt[a]), 4) for a in (0x475bb3d, 0x475bb68)] == [b"None", b"Some"]
      and cause_fmt[0x475bbb5].operands[0].imm == min(inner)
      and rip(inner[0x475b557]) == label + 9 and rip(inner[0x475b5c5]) == rip(caller[0x475bfe5]),
      "Option and Io/Ssl")
peer = decode(0x5d01740, SIZE, 0xfe7a1c)
shared = [rip(peer[0x5d01740 + off - 3]) for off in (60, 74, 173, 194)]
field, got, normal, pretty = shared
check(read(field, 4) == b"code" and rel[got] == 0x167d950 and
      read(normal, 2) == b" }" and read(pretty, 1) == b"}", "shared references")
dest = [label-10, field, code, got, label-5, cause, normal, pretty]
print("placements", " ".join(f"{k}->{v:#x}" for k, v in zip(OFFSETS, dest)))
wave = json.loads((WAVE / "records.json").read_text())
row = only(r for r in wave["records"] if r["start"] == START)
check(row["crate"] == "openssl" and "native_tls-" in row["cgu"] and
      row["relocations"] == [dict(offset=o, kind=9 if o == 74 else 2, width=4, addend=-4)
                             for o in OFFSETS], "Wave3 relocation schema")
pos = row["source_offset"]
source = (WAVE / "bodies.bin").read_bytes()[pos:pos+SIZE]
check(digest(source) == row["source_body_sha256"] and
      all(source[o:o+4] == bytes(4) for o in OFFSETS), "unlinked input")
candidate = place(source, dest)

# Only now open the held-out body and earlier partial placement.
target = read(START, SIZE)
ins = decode(START, SIZE, 0xefec28)
check([i.address-START+i.disp_offset for i in ins.values() if i.disp_size == 4 and
       any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)]
      == OFFSETS and ins[START+SIZE-1].mnemonic == "ret", "field boundaries")
pending = [START]
seen = set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    i = ins[pc]
    if i.group(cs.CS_GRP_JUMP):
        pending.append(i.operands[0].imm)
    if i.mnemonic not in ("jmp", "ret"):
        pending.append(pc + i.size)
check(seen == set(ins), "unreachable instructions")
old = only(r for r in json.loads((PEER / "comparison.json").read_text())["records"] if r["start"] == START)
pos = old["source_offset"]
partial = (PEER / "placed.bin").read_bytes()[pos:pos+SIZE]
check(digest(partial) == old["source_body_sha256"] and
      (equal(source, target), equal(partial, target)) == (186, 202), "baselines")
compare(candidate, target)
print(old["id"], "186 -> 202 -> 218/218", len(ins), "instructions", digest(candidate))
for n in range(8):
    wrong = dest.copy()
    wrong[n] += 8
    check(place(source, wrong) != target, "shift accepted")
differences = SIZE - equal(place(source, old["destinations"]), target)
check(differences == 14, "prior rejected placement")
print("wrong-peer differences", differences)
for n in range(SIZE):
    bad = bytearray(candidate)
    bad[n] ^= 1
    try:
        compare(bad, target)
    except ValueError:
        continue
    raise ValueError("corruption accepted")
print("rejected 8 shifts and 218 corruptions")
if "--emit" in sys.argv:
    (HERE / "linked.bin").write_bytes(candidate)
compare((HERE / "linked.bin").read_bytes(), candidate)
