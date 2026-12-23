"""Offline #115 exact-read progress check. No captured code is run."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

import capstone
from capstone.x86 import X86_REG_RIP, X86_OP_MEM
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE record, extent, success test, report join, print slot call, transform slot call
READERS = [
    (0x1185f50, 0x2b788e0, 0x2b79e2e, 0x2b7982f, 0x2b799e9, 0x2b799ba, 0x2b79ace),
    (0x13ae534, 0x5ab4390, 0x5ab5b4d, 0x5ab5536, 0x5ab56ed, 0x5ab56b8, 0x5ab57d5),
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check(code, start, join, emit, transform, verbose):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = list(md.disasm(code, start))
    by_va = {i.address: i for i in rows}
    require(rows[-1].address == transform, "incomplete decode")
    for i in rows:
        if i.mnemonic.startswith("j"):
            # All destinations in the slice must start an instruction.
            dest = i.operands[0].imm
            require(not start <= dest <= transform or dest in by_va, "branch boundary")
    require([(i.mnemonic, i.op_str) for i in rows[:8]] == [
        ("test", "r14, r14"), ("jne", hex(0x2b79af1 if start == 0x2b7982f else 0x5ab57fe)),
        ("mov", "rax, qword ptr [rbx + 0x78]"),
        ("add", "rax, qword ptr [rbx + 0x80]"),
        ("mov", "rdi, 0xffffffffffffffff"),
        ("cmovae", "rdi, rax"), ("cmovae", "rdi, rax"),
        ("mov", "qword ptr [rbx + 0x78], rdi"),
    ], "completion path")
    cmp, branch = rows[8:10]
    require(cmp.mnemonic == "cmp" and cmp.op_str.startswith("rdi, "), "cursor compare")
    threshold = cmp.operands[1].imm
    require(branch.mnemonic == "jb" and branch.operands[0].imm == join,
            "unsigned progress bypass")
    k = rows.index(by_va[join])
    loop = rows[k:k+7]
    require([i.mnemonic for i in loop] == ["mov", "sub", "jbe", "cmp", "mov", "cmovb", "mov"]
            and loop[0].op_str == "rax, qword ptr [rbx + 0x58]"
            and loop[1].op_str == "rax, rdi"
            and loop[5].op_str == "rcx, rax"
            and loop[6].op_str == "qword ptr [rbx + 0x80], rcx", "next request")
    cap = loop[4].operands[1].imm
    require(loop[3].op_str == f"rax, {cap:#x}" and loop[4].op_str == f"ecx, {cap:#x}"
            and cap == threshold == 4_000_000, "threshold and cap")
    finish = loop[2].operands[0].imm
    require(by_va[finish].op_str == "byte ptr [rbx + 0x50], 0"
            and by_va[finish - 5].mnemonic == "jmp"
            and by_va[finish - 5].operands[0].imm < start, "loop or transform")
    refs = {}
    for i in rows:
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                refs[i.address + i.size + op.mem.disp] = i.address
    require(branch.address < refs[0x44e70c] < refs[0x43460d] < emit < join
            and refs[0x64e0ae8] == emit and refs[0x64e7790] == transform
            and by_va[emit].mnemonic == by_va[transform].mnemonic == "call", "xrefs")
    args = [i for i in rows[10:k] if i.mnemonic == "lea" and i.op_str in
            ("r14, [rbx + 0x78]", "rcx, [rbx + 0x58]")]
    require(len(args) == 2 and args[0].address < args[1].address < refs[0x44e70c],
            "progress arguments")
    if verbose:
        selected = rows[:10] + args + loop + [by_va[finish-5], by_va[finish]]
        for i in rows:
            if i in selected or i.address in refs.values():
                ref = next((f" -> {a:#x}" for a, v in refs.items() if v == i.address), "")
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{ref}")
    return threshold, cap, branch.address - start


def inspect():
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        require(hashlib.sha256(f.read()).hexdigest() == SHA, "target digest")
        elf = ELFFile(f)
        dwarf = elf.get_dwarf_info()
        s = dwarf.eh_frame_sec
        cfi = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
        ro = elf.get_section_by_name(".rodata")
        text = elf.get_section_by_name(".text")
        for va, template in [(0x44e70c, b"\x12reading bytes for \xc0\x02: \xc0\x01/\xc0\0"),
                             (0x43460d, b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0")]:
            f.seek(ro["sh_offset"] + va - ro["sh_addr"])
            require(f.read(len(template)) == template, "format data")
            print(hex(va), repr(template))
        for record, lo, hi, start, join, emit, transform in READERS:
            h = cfi._parse_entry_at(record - s.address).header
            require(h.initial_location == lo and h.address_range == hi-lo
                    and lo <= start < transform + 6 <= hi, "FDE")
            print(f"FDE {record:#x} [{lo:#x},{hi:#x})")
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            code = bytearray(f.read(transform + 6 - start))
            threshold, cap, off = check(code, start, join, emit, transform, True)
            require(code[off:off+2] == b"\x0f\x82", "jb encoding")
            code[off+1] = 0x86
            try:
                check(code, start, join, emit, transform, False)
            except ValueError as exc:
                require(str(exc) == "unsigned progress bypass", "wrong rejection")
                print(f"{start+off:#x} jb -> jbe rejected: {exc}")
            else:
                raise ValueError("corrupt branch accepted")
    return threshold, cap


if __name__ == "__main__":
    print("RE-012 #3911 node #115", SHA, "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    threshold, cap = inspect()
    cmd = ["cargo", "+1.95.0", "test", "-j2", "--locked", "--offline", "--manifest-path",
           "src/node115-frame-stream/Cargo.toml", "--", "--nocapture", "--test-threads=1"]
    print(" ".join(cmd))
    log = subprocess.check_output(cmd, cwd=ROOT, text=True,
                                  env=dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work/t09-target")))
    print(log, end="")
    traces = re.findall(r"wire=(\d+) progress=(\[[0-9, ]*\])", log)
    require([int(n) for n, _ in traces] == [cap-1, cap, 2*cap+1], "boundary cases")
    for length, observed in traces:
        total = int(length)
        ends = (min(offset + cap, total) for offset in range(0, total, cap))
        require(observed == str([n for n in ends if n >= threshold]), "trace mismatch")
    print("PASS: 2 reader paths, 2 rejected mutations, 3 matching Rust traces")
