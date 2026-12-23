#!/usr/bin/env python3
"""Offline RE-007 #3916. Run from the repository root with assertions enabled."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x44dcf80
crate = Path("src/node115-risk-ntl-share")
build = Path("work/42build").resolve()
node = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(node, "sha256").hexdigest() == SHA
print("RE-007 #3916 node #115", SHA, "capstone", cs.__version__)
elf = ELFFile(node)
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(va, size):
    for s in segments:
        off = va - s["p_vaddr"]
        if 0 <= off <= s["p_filesz"] - size:
            node.seek(s["p_offset"] + off)
            return node.read(size)
    raise ValueError(hex(va))


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def extent(fde, start, length):
    _, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert cie and fde + 8 + delta == start and size == length
    data = read(start, length)
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    print("FDE", hex(fde), hex(start), size, len(ins), "instructions")
    return data, ins


caller, c = extent(0x126bde4, 0x3db8470, 1299)
target, leaf = extent(0xec33d4, BASE, 548)
extent(0x12aa518, 0x4524e40, 369)
assert c[0x3db8525].op_str == hex(BASE)
for pc in (0x3db84b0, 0x3db84c3, 0x3db84c7, 0x3db84de, 0x3db84e6,
           0x3db8510, 0x3db8515, 0x3db8517, 0x3db851a, 0x3db851c,
           0x3db8525, 0x3db852a, 0x3db852f, 0x3db8630, 0x3db864c,
           0x3db8651, 0x3db866f, 0x3db8678, 0x3db8691, 0x3db8695,
           0x3db8698, 0x3db869a, 0x3db869d, 0x3db869f, 0x3db86d2,
           0x3db86f2, 0x3db870a, 0x3db875c, 0x3db8770, 0x3db883e,
           0x3db8855, 0x3db885e, 0x3db8862, 0x3db886c, 0x3db8871, 0x3db888d):
    i = c[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)


def filters(data):
    for start, end, expected in [
        (0x3db8510, 0x3db851c, [
            "cmp qword ptr [rcx + 0x10], 0", "je 0x3db84b0",
            "cmp dword ptr [rcx], 0", "jne 0x3db84b0"]),
        (0x3db8691, 0x3db869f, [
            "mov r13, qword ptr [rdx + 0x10]", "test r13, r13",
            "je 0x3db8630", "cmp dword ptr [rdx], 0", "jne 0x3db8630"]),
    ]:
        block = data[start - 0x3db8470:end - 0x3db8470]
        assert [i.mnemonic + " " + i.op_str for i in md.disasm(block, start)] == expected


def reject(name, check, damaged):
    try:
        check(damaged)
    except AssertionError:
        print("rejected", name)
        return
    raise ValueError("accepted " + name)


filters(caller)
bad = bytearray(caller)
bad[0x3db869d - 0x3db8470] ^= 1
reject("later filter JNE -> JE", filters, bad)

# Derive S or GOT(S) exclusively from disjoint instructions in the second loop.
dyn = {r["r_offset"]: r["r_addend"] for r in
       elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}


def peer(pc):
    i = c[pc]
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return pc + i.size + i.disp


sites = [
    (0x3db871f, 8), (0x3db872b, 16), (0x3db878f, 8), (0x3db879d, 8),
    (0x3db87c0, 8), (0x3db87d1, 8),
    (0x3db892c, ("clearinghouse.rs", 179, 98)), (0x3db8933, ("unwrap_failed", 0x1680c10)),
    (0x3db8894, ("impl_ntl.rs", 70, 1)), (0x3db889b, ("quantity_alert", 0x4524e40)),
    (0x3db88d1, ("impl_ntl.rs", 70, 1)), (0x3db88d8, ("quantity_alert", 0x4524e40)),
    (0x3db893b, ("oracle.rs", 433, 18)), (0x3db8942, ("panic_bounds_check", 0x1680cbf)),
]
version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
assert version.startswith("rustc 1.95.0 ")
print(version)
env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(build),
           RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                "--bin", "recon", "-q"], cwd=crate, env=env, check=True)
path, = (build / "release/deps").glob("recon-*ntl_share_l1*.rcgu.o")
obj = ELFFile(path.open("rb"))
symtab = obj.get_section_by_name(".symtab")
fun, = [s for s in symtab.iter_symbols() if s.name.endswith("12ntl_share_l15share")]
sec = obj.get_section(fun["st_shndx"])
body = sec.data()
assert fun["st_value"] == 0 and fun["st_size"] == len(body) == len(target)
print("post-ThinLTO", fun.name, body.hex())
relas = obj.get_section_by_name(".rela" + sec.name)
assert relas["sh_info"] == fun["st_shndx"] and relas.num_relocations() == len(sites)
bindings = {}
predictions = {}
for rel, (pc, role) in zip(relas.iter_relocations(), sites):
    sym = symtab.get_symbol(rel["r_info_sym"])
    off, kind, add = rel["r_offset"], rel["r_info_type"], rel["r_addend"]
    addr = peer(pc)
    assert add == -4 and body[off:off + 4] == bytes(4)
    assert bindings.setdefault(rel["r_info_sym"], addr) == addr
    name = sym.name
    if isinstance(role, int):
        assert kind == 2 and name.startswith(".LCPI")
        value = obj.get_section(sym["st_shndx"]).data()[sym["st_value"]:][:role]
        assert value == read(addr, role)
        detail = value.hex()
    elif len(role) == 3:
        name = obj.get_section(sym["st_shndx"]).name
        assert kind == 2 and name.startswith(".data.rel.ro.")
        _, n, line, col = struct.unpack("<QQII", read(addr, 24))
        filename = read(dyn[addr], n).decode()
        assert (Path(filename).name, line, col) == role
        detail = f"{filename}:{line}:{col}"
        name = ".data.rel.ro.*." + name.split(".")[-1]
    else:
        assert kind == 9 and name.endswith(role[0]) and dyn[addr] == role[1]
        detail = "RELATIVE->" + hex(dyn[addr])
    predictions[off] = addr + add - (BASE + off)
    print(f"+{off:x} type={kind} A={add} {name} peer={pc:x} S/slot={addr:x} "
          f"disp={predictions[off]} {detail}")


def compare(data):
    fields = set()
    for off, expected in predictions.items():
        assert struct.unpack_from("<i", data, off)[0] == expected
        fields.update(range(off, off + 4))
    assert len(fields) == 56
    assert all(x == y for j, (x, y) in enumerate(zip(body, data)) if j not in fields)


compare(target)
print("raw", sum(a == b for a, b in zip(body, target)), "/548; 492 fixed + 14 peer fields verified")
for off in predictions:
    bad = bytearray(target)
    bad[off] ^= 1
    reject(f"displacement bit flip +{off:x}", compare, bad)
