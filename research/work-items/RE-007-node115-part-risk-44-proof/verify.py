#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline verification. Run from the repository root with Python assertions enabled."""
import hashlib
import itertools
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

if not __debug__:
    raise RuntimeError("requires assertions")
target = Path("artifacts/node/115/hl-node")
source = Path("src/node115-risk-asset-ntl-fold")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with target.open("rb") as f:
    assert hashlib.sha256(f.read()).hexdigest() == digest
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        data = f.read(size)
        assert len(data) == size
        return data

    # zR, PC-relative sdata4. Do not infer boundaries from the next index row.
    cie = elf.get_section_by_name(".eh_frame")["sh_addr"]
    assert read(cie + 8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"

    def check_range(raw, va, start, end):
        length, back, rel, extent = struct.unpack("<IIiI", raw)
        assert length >= 12 and va + 4 - back == cie
        assert va + 8 + rel == start and extent == end - start

    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    inst = {}
    for va, start, end in [(0xebcca4, 0x44868f0, 0x4487597),
                           (0xe07da4, 0x37c1480, 0x37c16e8),
                           (0xed01f0, 0x45547e0, 0x4554901)]:
        raw = read(va, 16)
        check_range(raw, va, start, end)
        if start == 0x44868f0:
            corrupt = raw[:12] + struct.pack("<I", end - start - 1)
            try:
                check_range(corrupt, va, start, end)
            except AssertionError:
                print("control: caller FDE shortened by one byte rejected")
            else:
                raise AssertionError("accepted truncated FDE")
        body = read(start, end - start)
        decoded = list(dis.disasm(body, start))
        assert sum(i.size for i in decoded) == len(body)
        inst.update((i.address, i) for i in decoded)
        print(f"FDE {va:x} {start:x}..{end:x} {len(body)} B {len(decoded)} insns")

    def block(first, end):
        addr = first
        while addr < end:
            i = inst[addr]
            print(f"{addr:x} {i.mnemonic} {i.op_str}")
            if i.mnemonic.startswith("j"):
                assert int(i.op_str, 16) in inst
            addr += i.size
        assert addr == end

    for bounds in [(0x4486a44, 0x4486a65), (0x4486d09, 0x4486d1b),
                   (0x4487187, 0x448718c), (0x4487201, 0x4487218),
                   (0x4487237, 0x44872ac), (0x44873b7, 0x44873c1),
                   (0x448741e, 0x44874c2), (0x4487504, 0x4487529),
                   (0x37c14c0, 0x37c14d9), (0x37c1626, 0x37c162b),
                   (0x37c167d, 0x37c1684), (0x37c1697, 0x37c16b2)]:
        block(*bounds)

    def expect(addr, text):
        i = inst[addr]
        assert i.mnemonic + " " + i.op_str == text, hex(addr)

    for address, text in {
        0x4487201: "call 0x45547e0", 0x37c1626: "call 0x45547e0",
        0x4487248: "imul rcx, rbx", 0x448724c: "jo 0x44874b7",
        0x4487252: "add rcx, qword ptr [rsp + 0x20]", 0x4487257: "jo 0x44874b7",
        0x4487263: "js 0x4487504", 0x4487269: "cmp rcx, rax",
        0x4487283: "add r13, r10", 0x4487286: "jo 0x448741e",
        0x4487294: "js 0x448744e", 0x448729a: "cmp r13, r12",
        0x448741e: "sar r13, 0x3f", 0x4487422: "xor r13, rbp",
        0x448742f: "cmovno r13, rbx", 0x4487448: "jns 0x448729a",
        0x448745d: "mov qword ptr [rsp + 0x38], rsi",
        0x4487492: "call 0x37c1480", 0x448749f: "jne 0x44874b4",
        0x44874a4: "js 0x4487504", 0x44874a9: "cmp rdx, r14",
        0x44874bc: "mov qword ptr [rdi], r12",
    }.items():
        expect(address, text)
    assert read(0x7d3212, 43) == b"called `Result::unwrap()` on an `Err` value"
    relative = {a: b for a, t, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    for site, slot, path, line in [
        (0x4487428, 0x648ba08, b"l1/src/qtys/impl_sz.rs", 39),
        (0x4487512, 0x648ba38, b"l1/src/qtys/mod.rs", 847),
    ]:
        i = inst[site]
        assert i.mnemonic == "lea" and site + i.size + struct.unpack("<i", i.bytes[-4:])[0] == slot
        _, length, row, col = struct.unpack("<QQII", read(slot, 24))
        assert (read(relative[slot], length), row, col) == (path, line, 1)
        print(f"{site:x} location {slot:x} -> {relative[slot]:x} {path.decode()}:{row}:{col}")
    for site, dest in [(0x4487435, 0x4524e40), (0x4487523, 0x1680c30)]:
        i = inst[site]
        slot = site + i.size + struct.unpack("<i", i.bytes[-4:])[0]
        assert i.mnemonic == "call" and relative[slot] == dest
        print(f"{site:x} slot {slot:x} R_X86_64_RELATIVE {dest:x}")

# Static truth table for one cached row. The first and last comparisons
# deliberately use distinct bounds even when the two products coincide.
def taken(site, destination, x, y):
    i = inst[site]
    assert int(i.op_str, 16) == destination
    return {"jg": x > y, "jle": x <= y, "jbe": x % 2**64 <= y % 2**64}[i.mnemonic]


def decision(current, delta, cap, size, total):
    product = current * 3
    value = product + 2
    if not (-2**63 <= product < 2**63 and -2**63 <= value < 2**63):
        return "AssetLimit"
    if taken(0x448726c, 0x44874b7, value, cap):
        return "AssetLimit"
    new = min(2**63 - 1, max(-2**63, current + delta))
    if new >= 0 and not taken(0x448729d, 0x448744e, new, size):
        return "SizeLimit"
    return "Continue" if taken(0x44874ac, 0x44873b7, value, total) else "TotalLimit"


def run(*args, **env):
    return subprocess.check_output(args, env={**os.environ, **env}, text=True).strip()


def object_log(path):
    with path.open("rb") as obj:
        e = ELFFile(obj)
        symbols = e.get_section_by_name(".symtab")
        for name in ("rest_limits5check", "8try_fold"):
            sec, = [s for s in e.iter_sections() if s.name.startswith(".text.") and name in s.name]
            print(sec.name, sec.data().hex())
            relocs = e.get_section_by_name(".rela" + sec.name)
            for r in relocs.iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                label = sym.name or e.get_section(sym["st_shndx"]).name
                print(hex(r["r_offset"]), describe_reloc_type(r["r_info_type"], e), label, r["r_addend"])


print(run("rustc", "+1.95.0", "-Vv"))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    cases = out / "cases"
    counts = {}
    with cases.open("w") as stream:
        for row in itertools.product([-2**63, -3, 0, 1, 2, 2**63-1], [-2**63, -1, 0, 1, 2**63-1],
                                     [0, 4, 5, 8], [0, 1, 2, 2**63-1, 2**64-1], [0, 2, 5, 7, 8]):
            result = decision(*row)
            counts[result] = counts.get(result, 0) + 1
            print(*row, result, file=stream)
    assert len(counts) == 4
    print("cases per map", counts)
    print(run("cargo", "+1.95.0", "test", "-q", "--release", "--locked", "--offline", "-j2",
              "--manifest-path", source / "Cargo.toml", "--target-dir", out, "--test", "rest_limits",
              R44_CASES=str(cases.resolve())).split("; finished in")[0])
    deps = out / "release/deps"
    lib, = deps.glob("libasset_ntl_fold-*.rlib")
    run("rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-O", "-C", "overflow-checks=yes",
        "--emit=obj", "--extern", f"asset_ntl_fold={lib}", "-L", f"dependency={deps}",
        source / "fold/src/rest_limits.rs", "-o", out / "check.o")
    object_log(out / "check.o")
