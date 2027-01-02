"""Offline RE-001 #3906. Predict altlink call fields before reading target text."""
import hashlib
import json
import platform
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *args: subprocess.check_output(args, text=True)
capture = Path("artifacts/node/115/hl-node")
digest = sha(capture.read_bytes())
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", digest, platform.machine(), platform.python_version(), cs.__version__, elftools.__version__)
print(run("rustc", "+1.95.0", "-V").strip(), run("objdump", "--version").splitlines()[0])
lib = Path(run("rustc", "+1.95.0", "--print", "target-libdir").strip())
archive, = lib.glob("libstd-*.rlib")
rows = json.loads(Path("research/byte-windows/dep-rust-std.json").read_bytes())["windows"]
caller, = [r for r in rows if r["id"] == "node115-thinlto-5c83460"]
base = caller["start"]
if not (caller["component"] == "foundation" and caller["target"] == "node115"):
    raise AssertionError()
symbol = caller["label"].split()[-1]
print(archive.name, sha(archive.read_bytes()), symbol)
section = run("objdump", "-r", str(archive)).split("RELOCATION RECORDS FOR [.text." + symbol + "]:")
if not (len(section) == 2):
    raise AssertionError()
refs = [line.split() for line in section[1].split("\n\n")[0].splitlines()[2:]]
meta = [j for j, (_, _, s) in enumerate(refs) if "3sys2fs8metadata-" in s]
first, second = meta
lookup, = [j for j, (_, _, s) in enumerate(refs) if "15locate_build_id-" in s]
compare, = [j for j, (_, _, s) in enumerate(refs) if s.startswith("bcmp-")]
mapping, = [j for j in range(lookup, compare) if "5gimli4mmap-" in refs[j][2]]
if not (first < second < lookup < mapping < compare):
    raise AssertionError()

def relocations(row):
    link = row["relocations"]
    data = json.loads(Path(link["path"]).read_bytes())
    for key in link["pointer"]:
        data = data[key]
    return data

def body(row):
    entry = row["source"]
    with open(entry["path"], "rb") as f:
        f.seek(entry["offset"])
        code = f.read(row["end"] - row["start"])
    if not (sha(code) == entry["body_sha256"] and len(code) == row["end"] - row["start"]):
        raise AssertionError()
    return code

raw = body(caller)
fields = relocations(caller)
if not (len(fields) == 19 and all(r["width"] == 4 for r in fields)):
    raise AssertionError()
original = caller["prior_candidate"]["prior_candidate"]
orig = body(original)
old = relocations(original)
# Partition by the two metadata calls and the final candidate mapping.
groups = [(first, second, 1422, 2219), (second, lookup + 1, 2219, 2430),
          (mapping, compare, 2430, 2674)]
plan = {}
helpers = {}
for lo, hi, begin, end in groups:
    source = [r for r in refs[lo:hi] if r[1] == "R_X86_64_PLT32"]
    calls = [r for r in old if begin <= r["offset"] < end and r["kind"] == 4]
    for (pos, _, name), r in zip(source, calls, strict=True):
        off = r["offset"]
        if not (r in fields and r["addend"] == -4 and name.endswith("-0x0000000000000004")):
            raise AssertionError()
        if not (orig[off-1:off+4] == raw[off-1:off+4] == b"\xe8" + bytes(4)):
            raise AssertionError()
        sym = name.split("-")[0].split("._R")[-1]
        peer, = [w for w in rows if w["label"].split()[-1].split(".llvm.")[0] == "_R" + sym]
        addr = peer["start"]
        if not (addr >= caller["end"] or peer["end"] <= base):
            raise AssertionError()
        helpers[addr] = peer
        plan[off] = struct.pack("<i", addr + r["addend"] - (base + off))
        print(f"std+{pos} PLT32 {name} => caller+{off} {addr:#x} {plan[off].hex()}")
if not (len(plan) == 9 and len(helpers) == 7):
    raise AssertionError()

stream = capture.open("rb")
elf = ELFFile(stream)
def read(va, size):
    pos, = elf.address_offsets(va, size)
    stream.seek(pos)
    return stream.read(size)

def differences(a, b):
    return [j for j, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]

def mask(rs):
    return {j for r in rs for j in range(r["offset"], r["offset"] + r["width"])}

def frame(row):
    start, end = row["start"], row["end"]
    line, = [s for s in index if s.startswith(hex(start) + "\t")]
    cols = line.split()
    fde, cie = (int(x, 16) for x in cols[4:6])
    size, back, delta, length = struct.unpack("<IIiI", read(fde, 16))
    if not (size >= 12 and fde + 4 - back == cie and read(cie + 4, 4) == bytes(4)):
        raise AssertionError()
    if not (fde + 8 + delta == start and start + length == end == int(cols[1], 16)):
        raise AssertionError()
    data = read(start, length)
    if not (sha(data) == row["target_body_sha256"]):
        raise AssertionError()
    diff = differences(body(row), data)
    if not (set(diff) <= (mask(relocations(row)) if row.get("relocations") else set())):
        raise AssertionError()
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {row['id']} raw {length-len(diff)}/{length}", sha(data))
    return data

index = Path("work/index/node-115-fde.tsv").read_text().splitlines()
metadata, = [r for r in rows if r["label"].endswith("3sys2fs8metadata")]
for row in [*helpers.values(), metadata]:
    frame(row)
target = frame(caller)
before = differences(raw, target)
if not (len(before) == 65 and set(before) <= mask(fields)):
    raise AssertionError()
print("registered", sha(raw), "raw diff offsets", *before)
if not (set(differences(orig, raw)) <= mask(old)):
    raise AssertionError()
remaining = [r for r in fields if r["offset"] not in plan]
after = [j for j in before if j in mask(remaining)]

def mismatches(data):
    return [off for off, expected in plan.items() if data[off:off+4] != expected]

if not (len(after) == 35 and len(remaining) == 10):
    raise AssertionError()
if not (not mismatches(target)):
    raise AssertionError()
for r in fields:
    off = r["offset"]
    print(off, "kind", r["kind"], raw[off:off+4].hex(), target[off:off+4].hex(),
          "predicted" if off in plan else "open")
print("unexplained", len(remaining), "fields", len(after), "bytes", *after)
for off in plan:
    changed = bytearray(target)
    changed[off] ^= 1
    if not (mismatches(changed) == [off]):
        raise AssertionError()
print("nine independent displaced-call corruptions rejected")

engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
engine.detail = True
ins = {i.address: i for i in engine.disasm(target, base)}
if not (sum(i.size for i in ins.values()) == len(target)):
    raise AssertionError()
for off in plan:
    i = ins[base + off - 1]
    if not (i.mnemonic == "call" and i.size == 5 and i.operands[0].imm in helpers):
        raise AssertionError()

def slot(i):
    if not (i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address + i.size + i.operands[0].mem.disp

got = slot(ins[0x5c839ec])
if not (got == slot(ins[0x5c83d09])):
    raise AssertionError()
# Read the actual ELF64 Rela table. Require one RELATIVE entry for the shared slot.
rela = elf.get_section_by_name(".rela.dyn")
copy = slot(ins[0x5c83b1f])
compare_slot = slot(ins[0x5c83ce5])
if not (copy == compare_slot):
    raise AssertionError()
slots = {got: [], copy: []}
for addr, info, val in struct.iter_unpack("<QQq", rela.data()):
    if addr in slots:
        slots[addr].append((info, val))
bindings = slots[got]
(info, addend), = slots[copy]
if not (info & 0xffffffff == 6 and addend == 0):
    raise AssertionError()
if not (elf.get_section(rela["sh_link"]).get_symbol(info >> 32).name == "memcpy"):
    raise AssertionError()
print(f"memcpy GLOB_DAT {copy:#x} dynsym {info >> 32}")
if not (bindings == [(8, metadata["start"])]):
    raise AssertionError()
print(f"metadata GOT {got:#x} RELATIVE {metadata['start']:#x}")

def route(start, stop, taken, required):
    pc = start
    seen = []
    while pc != stop:
        if not (pc not in seen):
            raise AssertionError()
        seen.append(pc)
        i = ins[pc]
        pc += i.size
        if i.group(cs.CS_GRP_JUMP):
            if not (i.operands[0].type == cs.x86.X86_OP_IMM):
                raise AssertionError()
            if i.mnemonic == "jmp" or i.address in taken:
                pc = i.operands[0].imm
        else:
            if not (not i.group(cs.CS_GRP_RET)):
                raise AssertionError()
    if not (taken <= set(seen)):
        raise AssertionError()
    if not ([i for i in seen if ins[i].mnemonic == "call"] == required):
        raise AssertionError()
    print(f"path {start:#x} -> {stop:#x} taken", *(hex(x) for x in sorted(taken)),
          "calls", *(hex(x) for x in required))
    return set(seen)

# Call fallthrough only. Keep a single copy of the raw evidence for shared blocks.
used = route(0x5c8371c, 0x5c839b0, {0x5c83722}, [])
entry, join = 0x5c839b0, 0x5c83de5
used |= route(entry, join, {0x5c839f9}, [0x5c839ec, 0x5c83b00, 0x5c83b1f])
used |= route(entry, join, set(), [0x5c839ec, 0x5c83a1b, 0x5c83dd9])
used |= route(entry, join, {0x5c839f9, 0x5c83af6}, [0x5c839ec, 0x5c83dd9])
used |= route(join, 0x5c83eae, {0x5c83de8, 0x5c83e36}, [0x5c83e08, 0x5c83e79, 0x5c83ea9])
used |= route(0x5c83a91, 0x5c83acb, {0x5c83ab8}, [0x5c83a9f])
used |= route(0x5c83c73, 0x5c83cc4, set(), [0x5c83c92])
used |= route(0x5c83d09, 0x5c83d88, set(), [0x5c83d09, 0x5c83d34])
used |= route(0x5c83aae, 0x5c83dea, set(), [0x5c83ac1])
used |= route(0x5c83cd9, 0x5c83d09, set(), [0x5c83ce5])
used |= route(0x5c83d3b, 0x5c83dc4, {0x5c83d4b}, [0x5c83d99, 0x5c83dbe])
used |= route(join, 0x5c83779, set(), [])
if not ({base + off - 1 for off in plan} <= used):
    raise AssertionError()
for pc in sorted(used):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
