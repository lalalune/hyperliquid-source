"""Offline #115 range CFG, helper edges, Rust interval tests and negative controls."""
import hashlib
import platform
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src/node115-margin-range"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUTER, BELOW, THROUGH = 0x3CD80D0, 0x45510D0, 0x4550EE0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def decode(start, data):
    code = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in code.values()) == len(data), "incomplete decode")
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        check(pc in code, f"bad CFG edge {pc:x}")
        seen.add(pc)
        i = code[pc]
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
            pending.append(i.operands[0].imm)
        if i.mnemonic in ("ret", "jmp") or pc == 0x3CD828C:
            continue
        pending.append(pc + i.size)
    check(all(pc in seen or i.mnemonic in ("nop", "xchg") for pc, i in code.items()),
          "unvisited code")
    return code


def edges(code):
    for site, dest in [(0x3CD8184, THROUGH), (0x3CD81BA, BELOW),
                       (0x3CD81D2, BELOW), (0x3CD81E8, THROUGH)]:
        i = code[site]
        check(i.mnemonic == "call" and i.operands[0].imm == dest, f"xref {site:x}")
    for pc, op, dest in [(0x3CD810A, "jb", 0x3CD8134), (0x3CD812E, "ja", 0x3CD81DC),
                         (0x3CD8182, "jne", 0x3CD81BA), (0x3CD81D0, "jne", 0x3CD81E8),
                         (0x3CD8202, "jne", 0x3CD820E), (0x3CD822A, "ja", 0x3CD8234)]:
        check(code[pc].mnemonic == op and code[pc].operands[0].imm == dest,
              f"branch {pc:x}")


def native():
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "target")
        print("RE-007 #3916 Linux AMD64 #115", SHA)
        stream.seek(0)
        elf = ELFFile(stream)
        dwarf = elf.get_dwarf_info()
        sec = dwarf.eh_frame_sec
        frames = CallFrameInfo(sec.stream, sec.size, sec.address, dwarf.structs, for_eh_frame=True)
        for start, size, va in [(OUTER, 450, 0xE556F0), (BELOW, 226, 0xECFB14),
                                (THROUGH, 228, 0xECFAEC)]:
            entry = frames._parse_entry_at(va - sec.address)
            check((entry["initial_location"], entry["address_range"]) == (start, size), "FDE")
            off, = elf.address_offsets(start, size)
            stream.seek(off)
            data = stream.read(size)
            code = decode(start, data)
            print(f"FDE {va:x} VA {start:x} file {off:x} size {size} decoded {len(code)}",
                  hashlib.sha256(data).hexdigest())
            for pc, i in code.items():
                if start == OUTER or i.mnemonic in ("cmovb", "cmova", "adc", "sbb", "cmp"):
                    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            if start == OUTER:
                edges(code)
                bad = bytearray(data)
                bad[0x3CD810A - start] = 0x76  # jb -> jbe, still a valid CFG
                mutated = decode(start, bytes(bad))
                try:
                    edges(mutated)
                except ValueError as exc:
                    check(str(exc) == "branch 3cd810a", "wrong rejection")
                    print("rejected jb -> jbe:", exc)
                else:
                    raise ValueError("accepted equal-exclusion mutation")
            else:
                op = "adc" if start == BELOW else "sbb"
                check(sum(i.mnemonic == op for i in code.values()) == 2, op)


def rust():
    for sub in (".", "margin-leaf-a", "margin-leaf-b", "position-modes"):
        cmd = "cargo +1.95.0 test --offline --locked -j2 -- --nocapture"
        print(sub, cmd)
        run = subprocess.run(cmd.split(), cwd=SRC / sub, text=True, stdout=subprocess.PIPE, check=True)
        for line in run.stdout.splitlines():
            if line.startswith(("rejected/", "test result:")):
                print(line.split("; finished")[0])
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        tmp = Path(temp)
        source = (SRC / "src/lib.rs").read_text()
        needle = "Included(key) => self.partition(key, false)"
        check(source.count(needle) == 1, "lower arm")
        (tmp / "lib.rs").write_text(source.replace(needle, needle.replace("false", "true")))
        rustc = ["rustc", "+1.95.0", "--edition=2024"]
        subprocess.run(rustc + ["--crate-name=node115_margin_range", "--crate-type=lib", "lib.rs"],
                       cwd=tmp, check=True)
        subprocess.run(rustc + ["--test", SRC / "tests/flat_bounds.rs", "--extern",
                                "node115_margin_range=libnode115_margin_range.rlib", "-o", "test"],
                       cwd=tmp, check=True)
        bad = subprocess.run(["./test"], cwd=tmp, capture_output=True, text=True)
        check(bad.returncode == 101 and "Included(0)" in bad.stdout, "Rust mutant survived")
        print("lower Included -> count-through mutant exit", bad.returncode)
        print(next(line for line in bad.stdout.splitlines() if "Included(0)" in line))


if __name__ == "__main__":
    print(platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    native()
    rust()
