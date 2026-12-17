"""Static #115 tracker branch comparison. Only the independent Rust is run."""
import hashlib
import itertools
import os
from pathlib import Path
import re
import subprocess

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
os.chdir(ROOT)
SOURCE = Path("src/node115-risk-spot-hold-release")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3c003c0
if not __debug__:
    raise SystemExit("checks require Python assertions")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, data):
    rows = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in rows.values()) == len(data)
    for i in rows.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in rows
    return rows


def load():
    rows = {}
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
        print("RE-007 #3916 Linux AMD64 #115", SHA)
        elf = ELFFile(f)
        d = elf.get_dwarf_info()
        e = d.eh_frame_sec
        frames = CallFrameInfo(e.stream, e.size, e.address, d.structs, for_eh_frame=True)
        for start, end, va in [
            (0x3c0daf0, 0x3c0dc2d, 0xe50cb0),
            (START, 0x3c007fd, 0x1242a60),
            (0x45537a0, 0x455399d, 0xecffe4),
            (0x3f17ca0, 0x3f17de7, 0xe735e8),
            (0x370e120, 0x370e20c, 0xe062f4),
        ]:
            frame = frames._parse_entry_at(va - e.address)
            assert (frame["initial_location"], frame["address_range"]) == (start, end-start)
            f.seek(next(elf.address_offsets(start, end-start)))
            data = f.read(end-start)
            insns = decode(start, data)
            print(f"FDE {va:#x} [{start:#x},{end:#x}) {len(data)} B {len(insns)} instructions")
            rows.update(insns)
            if start == START:
                body = data
    return rows, body


def transitions(rows):
    # Unsigned setb and jbe. Search returns zero for an occupied key.
    lo = rows[0x3c003ed].operands[1].imm
    hi = rows[0x3c004be].operands[1].imm
    return {(tree, n, hit): int((tree and n >= lo) or (not hit and n > hi))
            for tree, n, hit in itertools.product([0, 1], [31, 32, 63, 64], [0, 1])}


def main():
    print("capstone", cs.__version__, "pyelftools", elftools.__version__)
    rows, body = load()
    for addr, expected in [
        (0x3c0dbe9, "add r14, 0x590"), (0x3c0dbf6, "mov rdx, r15"),
        (0x3c0dbf9, "call 0x3c003c0"), (0x3c0dc03, "sub rbx, rbp"),
        (0x3c003d1, "mov qword ptr [rsp], rdx"),
        (0x3c003e0, "mov rax, qword ptr [rdi + 0x18]"),
        (0x3c003e7, "neg rcx"), (0x3c003ea, "seto cl"),
        (0x3c003ed, "cmp rax, 0x20"), (0x3c003f1, "setb dl"),
        (0x3c003f4, "and dl, cl"), (0x3c003f9, "jne 0x3c00499"),
        (0x3c0046a, "call 0x3dc5720"), (0x3c00499, "movabs r13, 0x8000000000000000"),
        (0x3c004a6, "je 0x3c0058a"), (0x3c004b4, "call 0x45537a0"),
        (0x45537d9, "mov edx, 0x14"), (0x4553848, "mov eax, 1"),
        (0x4553985, "setne al"), (0x3c004b9, "test rax, rax"),
        (0x3c004bc, "je 0x3c00511"), (0x3c004be, "cmp qword ptr [r15 + 0x18], 0x3f"),
        (0x3c004c3, "jbe 0x3c00511"), (0x3c004fd, "call 0x3892850"),
        (0x3c00573, "mov qword ptr [r15], r13"), (0x3c005f0, "mov edx, 0x14"),
        (0x3c006c1, "call 0x3f17ca0"), (0x3f17d87, "call 0x4548bb0"),
        (0x3f17db4, "add rax, 0x18"), (0x3c006cc, "je 0x3c00730"),
        (0x3c006f5, "cmp rbx, qword ptr [rcx + rsi*8 + 0x10]"),
        (0x3c006fa, "seta r9b"), (0x3c006fe, "sbb r9b, 0"),
        (0x3c0070d, "je 0x3c006f0"), (0x3c00713, "test edi, edi"),
        (0x3c00715, "je 0x3c0075e"), (0x3c00727, "jb 0x3c00732"),
        (0x3c00737, "mov qword ptr [rsp + 0x18], rbx"),
        (0x3c00759, "call 0x370e120"), (0x3c0075e, "add rsp, 0x88"),
        (0x370e1b9, "mov qword ptr [rax + rcx*8 + 8], rdx"),
        (0x370e1c0, "inc qword ptr [r15 + 0x10]"),
    ]:
        i = rows[addr]
        actual = f"{i.mnemonic} {i.op_str}"
        print(f"{addr:x} {i.bytes.hex()} {actual}")
        assert actual == expected, expected

    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    print("lib.rs", hashlib.sha256((SOURCE / "src/lib.rs").read_bytes()).hexdigest())
    cmd = ["cargo", "+1.95.0", "test", "-j2", "--offline", "--locked", "--release",
           "--manifest-path", str(SOURCE / "Cargo.toml"), "--", "--nocapture", "--test-threads=1"]
    print(*cmd)
    out = subprocess.check_output(cmd, text=True, env=dict(os.environ, CARGO_TARGET_DIR="work/r25build"))
    for line in out.splitlines():
        if line.startswith(("test result:", "test ")):
            print(line)
    actual = {(int(a), int(n), int(h)): int(t) for a, n, h, t in
              re.findall(r"transition (\d) (\d+) (\d) (\d)", out)}
    assert transitions(rows) == actual
    print("Rust matches all", len(actual), "representation decisions")
    corrupt = bytearray(body)
    offset = 0x3c004be - START + rows[0x3c004be].imm_offset
    assert corrupt[offset] == 63
    corrupt[offset] = 64
    mutated = transitions(decode(START, bytes(corrupt)))
    diff = [k for k in actual if actual[k] != mutated[k]]
    assert diff == [(0, 64, 0)]
    print("Rejected cmp 63 -> 64 at", hex(START + offset), "mismatch (tree,count,hit)", diff)


if __name__ == "__main__":
    main()
