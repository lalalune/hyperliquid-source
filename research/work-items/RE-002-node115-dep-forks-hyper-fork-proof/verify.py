"""Run at repository root with assertions enabled. Never load the node as code."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

packet = Path(__file__).resolve().parent
root = packet.parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
base = 0x2e7d9e0
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(target.read_bytes()) == digest
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    return elf.stream.read(size)


inventory = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prior = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
assert inventory["target"]["sha256"] == prior["sha256"] == digest
files = next(x["source_files"] for x in inventory["forks"] if x["directory"] == "hyper-fork")
fact = next(x["evidence"] for x in prior["facts"] if x["value"] == "hyper-fork")
ro = elf.get_section_by_name(".rodata")
prefix = b"z_forks/hyper-fork/"
assert ro.data().count(prefix) == fact["occurrences"] == 200
assert ro["sh_offset"] + ro.data().index(prefix) == int(fact["file_offset"], 16)
assert set(re.findall(prefix + rb"([\w/]+\.rs)", ro.data())) == set(map(str.encode, files))
print("rodata", fact["file_offset"], fact["occurrences"], "paths", len(files))

if len(sys.argv) == 2:
    archive = Path(sys.argv[1])
    pin = sha(archive.read_bytes())
    assert pin == "b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55"
    with tarfile.open(archive) as tar:
        lines = tar.extractfile("hyper-0.14.16/src/client/connect/http.rs").read().splitlines()
    assert b"addrs.len() as u32" in lines[517] and lines[517].index(b"/") == 56
    print("public hyper 0.14.16", pin, "division 518:57")

rela = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def fde(addr, start, size):
    # zPLR CIE has pcrel sdata4 LSDA and initial PC encodings.
    _, delta, pc, length, n, lsda = struct.unpack("<IIiIBi", read(addr, 21))
    assert addr + 4 - delta == 0x103d604
    assert read(0x103d604 + 8, 17).hex() == "017a504c5200017810079b11244b051b1b"
    assert (addr + 8 + pc, length, n) == (start, size, 4)
    data = read(start, size)
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == size
    print("FDE", hex(start), size, "instructions", len(ins), "LSDA", hex(addr + 17 + lsda))
    return data, ins, addr + 17 + lsda


def rip(i):
    mem, = [op.mem for op in i.operands if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + mem.disp


def location(a, suffix, line, column):
    length, row, col = struct.unpack("<QII", read(a + 8, 16))
    name = read(rela[a], length).decode()
    assert name.endswith(suffix) and (row, col) == (line, column)
    print(hex(a), name, row, col)


_, caller, _ = fde(0x11b6900, 0x2e7c100, 5385)
body, ins, lsda = fde(0x11b6954, base, 367)
_, poll, _ = fde(0x1057060, 0x15aeae0, 3820)
assert read(lsda, 15).hex() == "ffff010bf20134a80200a602490000"
sites = [i.address for i in caller.values() if i.mnemonic == "call" and i.op_str == hex(base)]
assert sites == [0x2e7cf35, 0x2e7d0a5, 0x2e7d1d4, 0x2e7d252]
for site in sites:
    setup = [i for i in caller.values() if i.address < site][-5:]
    writes = [i for i in setup if cs.x86.X86_REG_R9 in i.regs_access()[1]]
    assert writes[-1].mnemonic == "lea" and writes[-1].op_str == "r9, [rsp + 0x1a0]"
    print(hex(site), " ".join(i.mnemonic + " " + i.op_str for i in setup))
assert caller[0x2e7cedf].op_str == "xmmword ptr [rsp + 0x1a0], xmm0"
assert caller[0x2e7cee8].op_str == "xmmword ptr [rsp + 0x1b0], xmm1"
assert poll[0x15aeb38].op_str == "word ptr [r14 + 0x28], 2"
assert poll[0x15aeb3e].mnemonic == "jne" and poll[0x15aeb3e].op_str == "0x15aec3e"
assert rip(poll[0x15aec8f]) == 0x44e4d0
print("poll", read(0x44e4d0, 32).hex())
for i in ins.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].imm in ins
        print(hex(i.address), i.mnemonic, i.op_str)
    if i.mnemonic == "call":
        dest = rip(i) if i.operands[0].type == cs.CS_OP_MEM else i.operands[0].imm
        print(hex(i.address), "call", hex(dest), hex(rela.get(dest, dest)))
assert [rip(ins[a]) for a in (0x2e7dae5, 0x2e7db00, 0x2e7db2d, 0x2e7db41)] == [0x64df770]*2 + [0x64df4a0]*2
location(rip(ins[0x2e7dad9]), "library/core/src/time.rs", 201, 18)
location(rip(ins[0x2e7daf4]), "z_forks/hyper-fork/src/client/connect/http.rs", 546, 55)
for a, n in [(0x2e7dad2, 25), (0x2e7daed, 53)]:
    print(hex(a), repr(read(rip(ins[a]), n)))

out = Path("work/hcbuild").resolve()
cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j2",
       "--manifest-path", str(packet / "Cargo.toml")]
env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-Csave-temps")
print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
subprocess.run(cmd, env=env, check=True)
binary = out / "release/remote_probe"
deps = out / "release/deps"
exe, = [f for f in deps.glob("remote_probe-*") if f.samefile(binary)]
obj, = deps.glob(exe.name + ".remote_probe.*.rcgu.o")
o = ELFFile(obj.open("rb"))
section, = [s for s in o.iter_sections() if s.name.startswith(".text._ZN12remote_probe6remote17h")]
built = section.data()
rels = o.get_section_by_name(".rela" + section.name)
symbols = o.get_section(rels["sh_link"])
fields = []
for r in rels.iter_relocations():
    sym = symbols.get_symbol(r["r_info_sym"])
    name = sym.name or o.get_section(sym["st_shndx"]).name.split("..")[0]
    fields.append((r["r_offset"], r["r_info_type"]))
    assert r["r_addend"] == -4
    print("object", hex(r["r_offset"]), r["r_info_type"], name)
assert fields == [(245,2),(257,2),(263,9),(272,2),(284,2),(314,4),(329,9),(349,9),(357,4)]
linked = ELFFile(binary.open("rb"))
symbol, = linked.get_section_by_name(".symtab").get_symbol_by_name(section.name[6:])
assert symbol["st_size"] == len(built)
linked.stream.seek(next(linked.address_offsets(symbol["st_value"])))
assert linked.stream.read(242) == built[:242]
cold = list(md.disasm(built[242:290], 242))
assert [i.address for i in cold if i.mnemonic == "call"] == [261]
assert cold[-1].mnemonic == "jmp" and cold[-1].operands[0].imm == 261
assert len(built) == 361 and ins[base + 241].mnemonic == "ret"
print("target", sha(body), "object section", sha(built))
print("target bytes", body.hex())
print("object bytes", built.hex())


def compare(data):
    if data[:242] != built[:242]:
        raise ValueError("entry mismatch")
    # LSDA landing pad at target +296, object +290. Skip only four rel32 fields.
    excluded = {pos - 290 + j for pos, _ in fields[-4:] for j in range(4)}
    if any(data[296+i] != built[290+i] for i in range(71) if i not in excluded):
        raise ValueError("cleanup mismatch")


compare(body)
print("entry through ret 242/242 raw", sha(body[:242]))
print("panic blocks unequal 54 vs 48; cleanup 55/71 unmasked equal")
for offset in (0x29, 0xe7, 0x149):
    bad = bytearray(body)
    bad[offset] ^= 1
    try:
        compare(bad)
    except ValueError as error:
        print("rejected", hex(base + offset), error)
    else:
        raise AssertionError("corruption accepted")
