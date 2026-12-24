#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline comparison of the later-row conversion in the #115 collector."""
import hashlib
import io
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CHILD = ROOT / "src/node115-risk-ntl-share/qtys/src/lib.rs"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x3db8470
# Half-open post-ThinLTO convert offsets and corresponding collector instructions.
RUNS = [(0x91, 0xe1, 0x3db8710), (0xe9, 0xf2, 0x3db8770),
        (0xff, 0x110, 0x3db877c), (0x179, 0x185, 0x3db878f),
        (0x187, 0x18f, 0x3db879d), (0x191, 0x195, 0x3db87a7),
        (0x1ab, 0x1c3, 0x3db87b4), (0x112, 0x11a, 0x3db87d1),
        (0x12a, 0x12e, 0x3db87dd)]


def build():
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip(),
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        shutil.copy(HERE / "probe.rs", folder)
        lib = "libntl_share_qtys.rlib"
        subprocess.run(rust + ["-O", "--crate-type", "rlib", "--crate-name",
                       "ntl_share_qtys", "--edition=2021", str(CHILD), "-o", lib],
                       cwd=tmp, check=True)
        subprocess.run(rust + ["-O", "-C", "lto=thin", "-C", "save-temps",
                       "-C", "overflow-checks=yes", "--extern",
                       "ntl_share_qtys=" + lib, "probe.rs"], cwd=tmp, check=True)
        obj, = folder.glob("probe.probe*.rcgu.o")
        return ELFFile(io.BytesIO(obj.read_bytes()))


def decode(body, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == len(body)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    return ins


def collector(elf):
    dwarf = elf.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    cfi = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
    text = elf.get_section_by_name(".text")
    for ptr, start, size in [(0xec33d4, 0x44dcf80, 548), (0x126bde4, BASE, 1299)]:
        fde = cfi._parse_entry_at(ptr - eh.address)
        assert (fde["initial_location"], fde["address_range"]) == (start, size)
        elf.stream.seek(text["sh_offset"] + start - text["sh_addr"])
        body = elf.stream.read(size)
        ins = decode(body, start)
        print(f"FDE {ptr:#x} {start:#x}+{size} instructions={len(ins)} local jumps OK")
    call = ins[0x3db8525]
    assert call.mnemonic == "call" and call.operands[0].imm == 0x44dcf80
    print("first-row", hex(call.address), call.mnemonic, call.op_str)
    return body


def check_context(body, verbose=False):
    ins = decode(body, BASE)
    # All intervening instructions, including the zero-denominator back edge
    # and the separate block between the fast path and clamp.
    expected = {
        0x861e: "movabs r15, 0x7fffffffffffffff",
        0x8691: "mov r13, qword ptr [rdx + 0x10]", 0x8695: "test r13, r13",
        0x8698: "je 0x3db8630", 0x869a: "cmp dword ptr [rdx], 0",
        0x869d: "jne 0x3db8630", 0x86e4: "mov r14, qword ptr [rax + rcx + 0x20]",
        0x86e9: "test r14, r14", 0x86ec: "js 0x3db892c",
        0x86f2: "imul r14, r13", 0x86f6: "jo 0x3db892c",
        0x86fc: "mov rax, qword ptr [rsp + 0x90]", 0x8704: "mov rax, qword ptr [rax]",
        0x8707: "test rax, rax", 0x870a: "je 0x3db8630",
        0x8760: "mov rax, qword ptr [rsp + 0xa0]", 0x8768: "xorps xmm0, xmm0",
        0x876b: "cvtsi2sd xmm0, qword ptr [rax]", 0x8779: "and rax, r15",
        0x878d: "jg 0x3db87cc", 0x879b: "ja 0x3db87b4", 0x87a5: "ja 0x3db87b4",
        0x87ab: "jmp 0x3db87cc", 0x87ad: "xor eax, eax", 0x87af: "jmp 0x3db8678",
        0x87cc: "cvttsd2si rax, xmm1", 0x87d9: "cmova rax, r15",
        0x87e1: "mov r15d, 0", 0x87e7: "cmovnp r15, rax",
        0x87eb: "mov rax, r15", 0x87ee: "sub rax, r14", 0x87f1: "jo 0x3db8892",
        0x880f: "sub rax, r15", 0x8812: "jo 0x3db88ca",
    }
    for i in ins.values():
        if 0x3db861e < i.address < 0x3db87e1:
            assert not any(i.reg_name(reg).startswith("r15") for reg in i.regs_access()[1])
    for off, value in expected.items():
        i = ins[0x3db0000 + off]
        assert i.mnemonic + " " + i.op_str == value, hex(i.address)
        if verbose:
            print(hex(i.address), value)
    return ins


def compare(obj, elf, body):
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
            "7convert17h" in s.name]
    code = sec.data()
    src = decode(code, 0)
    dst = check_context(body, True)
    ro = elf.get_section_by_name(".rodata")
    pool = ro.data()
    rela = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rela["sh_link"])
    constants = {}
    for r in rela.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        off = r["r_offset"]
        if r["r_info_type"] != 2:
            assert r["r_info_type"] == 4 and not any(a <= off < b for a, b, _ in RUNS)
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            print(f"outside runs +{off:x} PLT32 {name} {r['r_addend']}")
            continue
        section = obj.get_section(sym["st_shndx"])
        size = section["sh_entsize"]
        assert size in (8, 16) and r["r_addend"] == -4
        data = section.data()[sym["st_value"]:][:size]
        assert len(data) == size and pool.count(data) == 1
        addr = ro["sh_addr"] + pool.index(data)
        constants[off] = (addr, r["r_addend"])
        print(f"+{off:x} PC32 {sym.name} -4 {data.hex()} unique={addr:#x}")
    assert len(constants) == 9 and len(set(constants.values())) == 5
    predictions = {}
    raw = fields = 0
    for a, b, va in RUNS:
        assert a in src and b in src and va in dst and va+b-a in dst
        fragment = code[a:b]
        actual = body[va-BASE:va-BASE+b-a]
        same = sum(x == y for x, y in zip(fragment, actual))
        raw += same
        print(f"+{a:x}..{b:x} => {va:#x} raw={same}/{b-a} object={fragment.hex()}")
        expected = dict(enumerate(fragment, va))
        for off, (addr, addend) in constants.items():
            if a <= off < b:
                site = va + off - a
                assert off+4 <= b and fragment[off-a:off-a+4] == bytes(4)
                predicted = struct.pack("<i", addr + addend - site)
                print(f"  P={site:#x} predicted={predicted.hex()} actual={actual[off-a:off-a+4].hex()}")
                expected.update(enumerate(predicted, site))
                fields += 1
        assert not predictions.keys() & expected.keys()
        predictions.update(expected)
    context_bytes = {j for i in dst.values() if 0x3db8710 <= i.address < 0x3db87eb
                     and i.address not in predictions for j in range(i.address, i.address+i.size)}
    assert fields == 7 and len(predictions) == 166 and len(context_bytes) == 53
    def matches(sample):
        return all(sample[k-BASE] == v for k,v in predictions.items())
    assert matches(body)
    print(f"runs={len(RUNS)} raw={raw}/{len(predictions)} fields={fields} placed={len(predictions)}")
    for va in predictions:
        bad = bytearray(body)
        bad[va-BASE] ^= 1
        assert not matches(bad)
    bad = bytearray(body)
    bad[0x3db879b-BASE] ^= 1  # JA becomes JBE, still a valid local branch.
    try:
        check_context(bytes(bad))
    except AssertionError as err:
        assert err.args == ("0x3db879b",)
    else:
        raise AssertionError("inverted low-bound test accepted")
    print(f"rejected {len(predictions)} individual bit flips and inverted JA")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(target).hexdigest() == SHA
    print("node #115", SHA)
    binary = ELFFile(io.BytesIO(target))
    compare(build(), binary, collector(binary))
