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
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, platform.machine(), platform.python_version(), cs.__version__, elftools.__version__)
print(run("rustc", "+1.95.0", "-V").strip(), run("objdump", "--version").splitlines()[0])
lib = Path(run("rustc", "+1.95.0", "--print", "target-libdir").strip())
archive, = lib.glob("libstd-*.rlib")
rows = json.loads(Path("research/byte-windows/dep-rust-std.json").read_bytes())["windows"]
caller, = [r for r in rows if r["id"] == "node115-thinlto-5c83460"]
base = caller["start"]
assert caller["component"] == "foundation" and caller["target"] == "node115"
symbol = caller["label"].split()[-1]
print(archive.name, sha(archive.read_bytes()), symbol)
section = run("objdump", "-r", str(archive)).split("RELOCATION RECORDS FOR [.text." + symbol + "]:")
assert len(section) == 2
refs = [line.split() for line in section[1].split("\n\n")[0].splitlines()[2:]]
meta = [j for j, (_, _, s) in enumerate(refs) if "3sys2fs8metadata-" in s]
first, second = meta
lookup, = [j for j, (_, _, s) in enumerate(refs) if "15locate_build_id-" in s]
compare, = [j for j, (_, _, s) in enumerate(refs) if s.startswith("bcmp-")]
mapping, = [j for j in range(lookup, compare) if "5gimli4mmap-" in refs[j][2]]
assert first < second < lookup < mapping < compare

EXPECTED_OFFLINE_SHA256 = '7eb23a3d5e4c8b7e97125d637c73f990d7b7ea9a401d53749f37e663091baf55'

def offline_exact_mismatch(value):
    return None if __import__('hashlib').sha256(value).hexdigest() == EXPECTED_OFFLINE_SHA256 else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_bytes()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()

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
    assert sha(code) == entry["body_sha256"] and len(code) == row["end"] - row["start"]
    return code

raw = body(caller)
fields = relocations(caller)
assert len(fields) == 19 and all(r["width"] == 4 for r in fields)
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
        assert r in fields and r["addend"] == -4 and name.endswith("-0x0000000000000004")
        assert orig[off-1:off+4] == raw[off-1:off+4] == b"\xe8" + bytes(4)
        sym = name.split("-")[0].split("._R")[-1]
        peer, = [w for w in rows if w["label"].split()[-1].split(".llvm.")[0] == "_R" + sym]
        addr = peer["start"]
        assert addr >= caller["end"] or peer["end"] <= base
        helpers[addr] = peer
        plan[off] = struct.pack("<i", addr + r["addend"] - (base + off))
        print(f"std+{pos} PLT32 {name} => caller+{off} {addr:#x} {plan[off].hex()}")
assert len(plan) == 9 and len(helpers) == 7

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
    assert size >= 12 and fde + 4 - back == cie and read(cie + 4, 4) == bytes(4)
    assert fde + 8 + delta == start and start + length == end == int(cols[1], 16)
    data = read(start, length)
    assert sha(data) == row["target_body_sha256"]
    diff = differences(body(row), data)
    assert set(diff) <= (mask(relocations(row)) if row.get("relocations") else set())
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {row['id']} raw {length-len(diff)}/{length}", sha(data))
    return data

index = Path("work/index/node-115-fde.tsv").read_text().splitlines()
metadata, = [r for r in rows if r["label"].endswith("3sys2fs8metadata")]
for row in [*helpers.values(), metadata]:
    frame(row)
target = frame(caller)
before = differences(raw, target)
assert len(before) == 65 and set(before) <= mask(fields)
print("registered", sha(raw), "raw diff offsets", *before)
assert set(differences(orig, raw)) <= mask(old)
remaining = [r for r in fields if r["offset"] not in plan]
after = [j for j in before if j in mask(remaining)]

def mismatches(data):
    return [off for off, expected in plan.items() if data[off:off+4] != expected]

assert len(after) == 35 and len(remaining) == 10
assert not mismatches(target)
for r in fields:
    off = r["offset"]
    print(off, "kind", r["kind"], raw[off:off+4].hex(), target[off:off+4].hex(),
          "predicted" if off in plan else "open")
print("unexplained", len(remaining), "fields", len(after), "bytes", *after)
for off in plan:
    changed = bytearray(target)
    changed[off] ^= 1
    assert mismatches(changed) == [off]
print("nine independent displaced-call corruptions rejected")

engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
engine.detail = True
ins = {i.address: i for i in engine.disasm(target, base)}
assert sum(i.size for i in ins.values()) == len(target)
for off in plan:
    i = ins[base + off - 1]
    assert i.mnemonic == "call" and i.size == 5 and i.operands[0].imm in helpers

def slot(i):
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.operands[0].mem.disp

got = slot(ins[0x5c839ec])
assert got == slot(ins[0x5c83d09])
# Read the actual ELF64 Rela table. Require one RELATIVE entry for the shared slot.
rela = elf.get_section_by_name(".rela.dyn")
copy = slot(ins[0x5c83b1f])
compare_slot = slot(ins[0x5c83ce5])
assert copy == compare_slot
slots = {got: [], copy: []}
for addr, info, val in struct.iter_unpack("<QQq", rela.data()):
    if addr in slots:
        slots[addr].append((info, val))
bindings = slots[got]
(info, addend), = slots[copy]
assert info & 0xffffffff == 6 and addend == 0
assert elf.get_section(rela["sh_link"]).get_symbol(info >> 32).name == "memcpy"
print(f"memcpy GLOB_DAT {copy:#x} dynsym {info >> 32}")
assert bindings == [(8, metadata["start"])]
print(f"metadata GOT {got:#x} RELATIVE {metadata['start']:#x}")

def route(start, stop, taken, required):
    pc = start
    seen = []
    while pc != stop:
        assert pc not in seen
        seen.append(pc)
        i = ins[pc]
        pc += i.size
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            if i.mnemonic == "jmp" or i.address in taken:
                pc = i.operands[0].imm
        else:
            assert not i.group(cs.CS_GRP_RET)
    assert taken <= set(seen)
    assert [i for i in seen if ins[i].mnemonic == "call"] == required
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
assert {base + off - 1 for off in plan} <= used
for pc in sorted(used):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
