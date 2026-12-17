"""Offline replay from repository root. Never load the target as code."""
import csv
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("run without -O")

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMMON, PAIR = 0x3c049a0, 0x46dfab0
CALLERS = {0x283b5b0: 0xd5b194, 0x567c830: 0xf8e230, 0x567d220: 0xf8e2d0}
RUST = ["rustc", "+1.95.0"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(va, n):
    for start, end, off in segments:
        if start <= va and va+n <= end:
            return image[off+va-start:off+va-start+n]
    raise ValueError(hex(va))


def fde(addr, start, size):
    length, back, delta, span = struct.unpack("<IIiI", read(addr, 16))
    assert addr+4-back == 0xca6ed8 and addr+8+delta == start and span == size
    return read(addr+16, length-12)


def decode(data, addr):
    ins = list(md.disasm(data, addr))
    assert sum(i.size for i in ins) == len(data)
    return {i.address: i for i in ins}


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+i.disp


def reject(name, fn, *args):
    try:
        fn(*args)
    except AssertionError:
        print("rejected", name)
        return
    raise RuntimeError("accepted " + name)


def caller(start, data):
    ins = decode(data, start)
    a = start+0x1b6
    for site, slot in [(a-26, 0x64e69e0), (a, 0x64e69e8)]:
        assert ins[site].mnemonic == "call" and rip(ins[site]) == slot
    assert ins[a-15].mnemonic == "je" and ins[a-15].operands[0].imm == a+17
    assert ins[a+11].mnemonic == "jne"
    success = ins[a+11].operands[0].imm
    for pc, op in [(a-20, "cmp byte ptr [rsp + 0x20], 1"),
                   (a-13, "mov rsi, qword ptr [rsp + 0x28]"),
                   (a-8, "lea rdi, [rsp + 0x20]"), (a-3, "mov rdx, r12"),
                   (a+6, "cmp byte ptr [rsp + 0x20], 1"),
                   (a+17, "mov rax, qword ptr [rsp + 8]"),
                   (a+22, "mov word ptr [rax + 0x10], 0x193"),
                   (a+28, "mov byte ptr [rax + 0x12], 8"),
                   (success, "mov r8, qword ptr [rsp + 0x28]")]:
        assert ins[pc].mnemonic+" "+ins[pc].op_str == op, hex(pc)
    print(f"caller {start:#x} site={a:#x} error={a+17:#x} ok={success:#x}")


def compare(raw, target, addr, bindings):
    assert len(raw) == len(target)
    diff = [j for j, (x, y) in enumerate(zip(raw, target)) if x != y]
    placed = bytearray(raw)
    for off, dest in bindings.items():
        assert raw[off:off+4] == bytes(4)
        struct.pack_into("<i", placed, off, dest-(addr+off+4))
    assert placed == target
    return diff


def rebuild(tmp, producer):
    obj = tmp/"quote.o"
    opts = ["--cfg", "producer"] if producer else ["-Crelocation-model=static"]
    subprocess.run(RUST+["-O", "--crate-type=lib", "--emit=obj", *opts,
                         str(HERE/"quote.rs"), "-o", str(obj)], check=True)
    addr, size, unwind = (PAIR, 214, 0xef7424) if producer else (COMMON, 86, 0xe501e4)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        prefix = ".text._ZN5quote4pair" if producer else ".text.common"
        name, = [s.name for s in elf.iter_sections() if s.name.startswith(prefix)]
        raw = elf.get_section_by_name(name).data()
        rel = elf.get_section_by_name(".rela"+name)
        syms = elf.get_section(rel["sh_link"])
        fields = {}
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            assert r["r_addend"] == -4
            fields[r["r_offset"]] = (r["r_info_type"], sym.name or
                                     elf.get_section(sym["st_shndx"]).name)
        frames = elf.get_section_by_name(".eh_frame").data()
        assert frames[:24] == read(0xca6ed8, 24)
        frame, = [r["r_offset"]-8 for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                  if elf.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == name]
        length, back, _, span = struct.unpack_from("<IIII", frames, frame)
        assert span == size and back == frame+4
        cfi = frames[frame+16:frame+4+length].rstrip(b"\0")
        assert cfi == fde(unwind, addr, size).rstrip(b"\0")
    if producer:
        bindings = {169: 0x64768d8, 175: 0x64df830, 182: 0x6492f08,
                    194: 0x64df620, 201: 0x6492f08, 210: 0x64df620}
        for off in (169, 182, 201):
            kind, symbol = fields[off]
            assert kind == 2 and symbol.startswith(".data.rel.ro.") and symbol.endswith(".1" if off == 169 else ".2")
        assert fields[182] == fields[201]
        for off in (175, 194, 210):
            kind, symbol = fields[off]
            assert kind == 9 and symbol.endswith("unwrap_failed" if off == 175 else "panic_bounds_check")
    else:
        bindings = {12: PAIR}
        assert fields[12][0] == 4 and fields[12][1].startswith("_ZN5quote4pair")
    assert fields.keys() == bindings.keys()
    target = read(addr, size)
    diff = compare(raw, target, addr, bindings)
    print(f"{addr:#x} object={raw.hex()}\ntarget_sha256={sha(target)} diff={diff}")
    print(f"raw={size-len(diff)}/{size} placed={size}/{size} CFI={cfi.hex()}",
          " ".join(f"+{k}:{v:#x}" for k, v in bindings.items()))
    ins = decode(target, addr)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    if not producer:
        assert ins[addr+11].mnemonic == "call" and ins[addr+11].operands[0].imm == PAIR
        for off in (12, 19, 83):
            bad = bytearray(target)
            bad[off] ^= 1
            reject(f"target+{off}", compare, raw, bad, addr, bindings)


image = NODE.read_bytes()
assert sha(image) == SHA
print(SHA, sys.version.split()[0], cs.__version__, elftools.__version__,
      subprocess.check_output(RUST+["-V"], text=True).strip())
with NODE.open("rb") as f:
    elf = ELFFile(f)
    segments = [(s["p_vaddr"], s["p_vaddr"]+s["p_filesz"], s["p_offset"])
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    relas = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    text = elf.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()
slots = {a: d for a, t, d in relas if t == 8}
assert [a for a, d in slots.items() if d == COMMON] == [0x64e69e8]
for slot, dest in [(0x64e69e0, 0x3c068c0), (0x64df830, 0x1680c10), (0x64df620, 0x1680cbf)]:
    assert slots[slot] == dest
    print(f"RELATIVE {slot:#x} -> {dest:#x}")
for loc, line, col in [(0x64768d8, 119, 33), (0x6492f08, 590, 25)]:
    ptr, n, l, c = struct.unpack("<QQII", read(loc, 24))
    assert ptr == 0 and (l, c) == (line, col) and read(slots[loc], n) == b"l1/src/spot_meta.rs"
    print(f"{loc:#x} -> {slots[loc]:#x} l1/src/spot_meta.rs:{l}:{c}")
hits = [base+m.start() for m in re.finditer(rb"\xff[\x15\x25]", code)
        if base+m.start()+6+struct.unpack_from("<i", code, m.start()+2)[0] == 0x64e69e8]
assert hits == [a+0x1b6 for a in CALLERS]
for a, frame in CALLERS.items():
    fde(frame, a, 2541)
    data = read(a, 2541)
    caller(a, data)
bad = bytearray(data)
bad[0x1b6+31] ^= 1
reject("caller error code", caller, a, bad)
with tempfile.TemporaryDirectory(dir="work") as path:
    tmp = Path(path)
    for mode in (False, True):
        rebuild(tmp, mode)
    subprocess.run(RUST+["--test", "-O", str(HERE/"quote.rs"), "-o", str(tmp/"test")], check=True)
    subprocess.run([str(tmp/"test")], check=True)

# Report the checkout snapshot separately from the immutable binary proof.
if "--scope" in sys.argv:
    catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
    windows = {r["start"]: r for r in catalogue["windows"] if r["target"] == "node115"}
    with (HERE.parent/"RE-007-node115-risk-mapped-inventory/inventory.tsv").open() as f:
        inventory = {int(r["start_va"], 16): int(r["end_va"], 16)
                     for r in csv.DictReader(f, delimiter="\t")}
    counts = Counter()
    for a, end in inventory.items():
        r = windows.get(a)
        if not r or r["end"] != end:
            counts["no aligned window"] += 1
        else:
            counts[r["component"], r.get("dependency")] += 1
    print("mapped exact spans", len(inventory), counts)
    missing = [r for r in catalogue["extent_mismatches"]
               if r["target"] == "node115" and r["component"] == "risk"]
    print("extent mismatches", [(hex(r["start"]), r["end"]-r["start"]) for r in missing])
    for a in [*CALLERS, PAIR, 0x3c068c0, 0x1680c10, 0x1680cbf]:
        r = windows[a]
        assert sha(read(a, r["end"]-a)) == r["target_body_sha256"]
        print(hex(a), r["component"], r["label"][:85])
    print("candidate overlaps", [r["id"] for r in windows.values()
                                  if r["start"] < COMMON+86 and r["end"] > COMMON])
