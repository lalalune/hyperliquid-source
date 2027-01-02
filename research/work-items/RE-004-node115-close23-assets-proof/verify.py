"""Offline RE-004 wire decoder placement. Run from the repository root."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
BASE = Path("research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product")
BUILD = Path("work/c23build").resolve()
TRIPLE = "x86_64-unknown-linux-gnu"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(node.read_bytes()).hexdigest() == SHA
print("node115", SHA)
elf = ELFFile(node.open("rb"))
assert elf.get_machine_arch() == "x64"
relative = {p: a for p, t, a in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def function(start):
    row = index[start]
    va = int(row["fde_va"], 16)
    length, back, delta, size = struct.unpack("<IIiI", read(va, 16))
    cie = va + 4 - back
    assert cie == int(row["cie_va"], 16) and length >= 12
    assert va + 8 + delta == start and start + size == int(row["end_va"], 16)
    assert row["section"] == ".text"
    ins = {i.address: i for i in md.disasm(read(start, size), start)}
    assert sum(i.size for i in ins.values()) == size
    return ins


def slot(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def direct(i):
    assert i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


# Select the caller and all destinations without reading the decoder's operands.
consumer = function(0x50d6ab0)
entry = consumer[0x50d6ae3]
assert entry.mnemonic == "call"
assert consumer[0x50d6aee].op_str == "eax, 0x1a2"
assert consumer[0x50d6af5].op_str == "dword ptr [rsp + 0x28], 1"
start = relative[slot(entry)]
print(f"consumer {entry.address:#x} -> GOT {slot(entry):#x} -> {start:#x} tag 0x1a2")
pairs = set()
for origin, site in [(0x2c6fa00, 0x2c6fa52), (0x2c6fdb0, 0x2c6fe02)]:
    peer = function(origin)
    assert peer[site+5].mnemonic == "test" and peer[site+5].op_str == "al, 1"
    pairs.add(direct(peer[site]))
pair, = pairs
spot = function(pair)
assert spot[pair+19].op_str == "rdi, 0x5f5e100"
assert spot[0x46aa709].op_str == "word ptr [rsp + 0x10], 0xfc"
local_drop = direct(spot[0x46aa715])
dex = function(0x2753a70)
assert dex[0x2753a92].op_str == "rbx, rdx, 0x510"
assert dex[0x2753aa0].op_str == "word ptr [rsp], 0x156"
dex_drop = direct(dex[0x2753aa9])
assert local_drop != dex_drop
wire = function(0x46aae30)
assert wire[0x46aae5b].op_str == "rcx, 5" and wire[0x46aae63].op_str == "rdx, 0x48"
assert wire[0x46aae7d].op_str == "rcx, 2"
side, loc, bounds = (slot(wire[a]) for a in (0x46aae72, 0x46ab02e, 0x46ab038))
assert [wire[a].mnemonic for a in (0x46aae72, 0x46ab02e, 0x46ab038)] == ["call","lea","call"]
assert slot(spot[0x46aa74d]) == bounds
for helper in (local_drop, dex_drop, relative[side], relative[bounds]):
    function(helper)
    print(f"helper {helper:#x} FDE {index[helper]['size']} bytes")
print(f"side GOT {side:#x} -> {relative[side]:#x} bounds GOT {bounds:#x} -> {relative[bounds]:#x}")

version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
print(version, TRIPLE)
env = dict(os.environ, CARGO_TARGET_DIR=str(BUILD), CARGO_BUILD_JOBS="2", RUSTFLAGS="-C save-temps")
with BUILD.with_suffix(".log").open("w") as log:
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--target", TRIPLE,
                    "--offline", "--locked"], cwd=BASE/"harness", env=env,
                   stdout=log, stderr=subprocess.STDOUT, check=True)
record = json.loads((BASE/"windows.json").read_text())
sym = next(w["compiled_symbol"] for w in record["comparisons"] if int(w["start_hex"],16) == start)
objects = []
for path in (BUILD/TRIPLE/"release/deps").glob("*hl_i3908_b19_l1*rcgu.o.rcgu.o"):
    obj = ELFFile(path.open("rb"))
    for s in obj.get_section_by_name(".symtab").get_symbol_by_name(sym) or []:
        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
            objects.append((obj, s))
obj, symbol = objects[0]
assert len(objects) == 1
section = obj.get_section(symbol["st_shndx"])
body = section.data()
assert symbol["st_value"] == 0 and symbol["st_size"] == len(body) == 558
assert body == (BASE/"bodies.bin").read_bytes()[-558:]
print("STT_FUNC", sym, body.hex())


def relocs(sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        ref = obj.get_section(s["st_shndx"]) if isinstance(s["st_shndx"], int) else None
        yield r["r_offset"], r["r_info_type"], r["r_addend"], s.name or ref.name, ref


fields = {}
for off, kind, add, name, ref in relocs(section):
    assert add == -4 and body[off:off+4] == bytes(4)
    if "resolve7spot_of" in name:
        dest, typ = pair, 4
    elif "drop_in_place" in name and "L1Err" in name:
        if ref is None:
            assert ".llvm." in name
            dest, typ = dex_drop, 4
        else:
            dest, typ = local_drop, 4
    elif "Outcomes7side_of" in name:
        dest, typ = side, 9
    elif "panic_bounds_check" in name:
        dest, typ = bounds, 9
    else:
        assert ref.name.startswith(".data.rel.ro.")
        dest, typ = loc, 2
        (pos, rtype, plus, _, string), = relocs(ref)
        assert (pos, rtype, plus) == (0, 1, 0)
        n, line, column = struct.unpack("<QII", ref.data()[8:])
        path = string.data()[:n]
        assert (path, line, column) == (b"l1/src/spot_meta.rs", 590, 25)
        assert ref.data()[8:] == read(loc+8,16) and read(relative[loc],n) == path
        print(f"Location R_X86_64_64 -> {path.decode()}:{line}:{column} target RELATIVE {relative[loc]:#x}")
    assert kind == typ
    fields[off] = dest
    print(f"+{off:#05x} type={kind} A={add} {name} placement={dest:#x} rel32={dest+add-start-off:+#x}")
assert len(fields) == 7

# Compare separate ranges and relocation equations. Never write linked code.
def compare(raw, placements):
    cursor = 0
    for off, dest in sorted(placements.items()):
        if off < cursor or body[cursor:off] != raw[cursor:off]:
            raise ValueError("non-relocation")
        if struct.unpack_from("<i", raw, off)[0] != dest - 4 - (start + off):
            raise ValueError("relocation")
        cursor = off + 4
    if body[cursor:] != raw[cursor:]:
        raise ValueError("non-relocation")


decoder = function(start)
target = read(start, len(body))
assert len(target) == int(index[start]["size"])
compare(target, fields)
diff = [i for i,(x,y) in enumerate(zip(body,target)) if x != y]
assert len(diff) == 26
print("unlinked differing offsets", *diff)
print("530 invariant + 28 relocation bytes validated, residual 0/558")
for ins in decoder.values():
    if ins.group(cs.CS_GRP_JUMP):
        assert ins.operands[0].type == cs.CS_OP_IMM and ins.operands[0].imm in decoder
assert {i.address-start+i.size-4 for i in decoder.values()
        if i.mnemonic == "call" or (i.mnemonic == "lea" and i.operands[-1].mem.base == cs.x86.X86_REG_RIP)} == set(fields)
assert decoder[0x46aac4f].op_str == "0x46aae1e"
assert decoder[0x46aac5d].op_str == "rcx, 5" and decoder[0x46aac65].op_str == "r12, 0x48"
assert decoder[0x46aac7d].op_str == "rcx, 2"
assert decoder[0x46aad1c].op_str == "rax, r15, 0x510"
assert decoder[0x46aad27].op_str == "word ptr [rsp], 0x156"
assert decoder[0x46aade6].op_str == "word ptr [rbx], 0x1a2"
print("CFG", len(decoder), "instructions", sum(i.group(cs.CS_GRP_JUMP) for i in decoder.values()), "internal branches")

# In this zR CIE, the FDE uses sdata4 PC-relative encoding with no LSDA.
eh = obj.get_section_by_name(".eh_frame")
(pos, kind, add, _, _), = [r for r in relocs(eh) if r[4] and r[4].name == section.name]
assert (pos,kind,add) == (32,2,0)
cie = eh.data()[:24]
fde = eh.data()[pos-8:pos+56]
assert cie[8:17] == bytes.fromhex("017a5200017810011b")
assert struct.unpack_from("<IIII",fde) == (60,28,0,len(body))
row = index[start]
fv, cv = (int(row[k],16) for k in ("fde_va","cie_va"))
assert read(cv,24) == cie


def check_frame(data):
    if (data[:4] != fde[:4] or data[12:] != fde[12:] or
            struct.unpack_from("<Ii",data,4) != (fv+4-cv, start-(fv+8))):
        raise ValueError("unwind")


frame = read(fv,64)
check_frame(frame)
print(f"CIE {cv:#x} {cie.hex()} FDE {fv:#x} object {fde.hex()} PC32 +0x20 A=0")
print("CIE 24/24 FDE 56 invariant + 8 placement bytes validated")


def reject(reason, fn, *args):
    try:
        fn(*args)
    except ValueError as e:
        assert str(e) == reason
        return
    raise AssertionError("accepted corrupt " + reason)


def flip(data, i):
    if not 0 <= i < len(data):
        raise ValueError('flip index out of range')
    damaged = bytearray(data)
    damaged[i] ^= 1
    return damaged


for off in fields:
    reject("relocation", compare, flip(target,off), fields)
reject("non-relocation", compare, flip(target,0x60), fields)
reject("relocation", compare, target, {
    k: {dex_drop: local_drop, local_drop: dex_drop}.get(v, v) for k,v in fields.items()})
for off in (4,8,20):
    reject("unwind", check_frame, flip(frame,off))
print("REJECT 7 displacement flips, stride flip, swapped drop copies, CIE link, PC, CFI")
