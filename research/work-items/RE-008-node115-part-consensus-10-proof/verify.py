"""Static #115 batch dispatch and source regression. Run from repository root."""
import hashlib
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = Path("artifacts/node/115/hl-node")
SRC = Path("src/node115-consensus-batch-floor")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(value, reason):
    if not value:
        raise ValueError(reason)


def decode(data, start):
    rows = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in rows.values()) == len(data), "partial decode")
    return rows


def inspect(rows):
    # Follow normal in-frame edges, treating calls as returning, until the
    # first named effect on each path. Stop at the loop latch before reentry.
    stops = {0x2705b72: "next", 0x2705e3d: "write", 0x2706020: "verify",
             0x2705f00: "recheck", 0x2705cf9: "gate"}

    def frontier(start):
        todo, seen, effects = [start], set(), set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            if pc in stops:
                effects.add(stops[pc])
                continue
            i = rows[pc]
            if i.group(capstone.CS_GRP_JUMP):
                check(i.operands[0].type == capstone.CS_OP_IMM, "indirect jump")
                todo.append(i.operands[0].imm)
            if i.mnemonic != "jmp":
                todo.append(pc + i.size)
        return sorted(effects)

    for pc, op, taken, fall in [
        (0x2705c9a, "je", ["next", "write"], ["gate", "next", "write"]),
        (0x2705cf3, "je", ["next", "write"], ["gate"]),
        (0x2705d55, "jae", ["recheck"], ["next"]),
        (0x2705f9d, "je", ["next"], ["next", "verify"]),
        (0x2705fea, "je", ["next"], ["verify"]),
    ]:
        i = rows[pc]
        check(i.mnemonic == op, f"condition {pc:x}")
        actual = frontier(i.operands[0].imm), frontier(pc + i.size)
        check(actual == (taken, fall), f"edges {pc:x}: {actual}")
        print(f"{pc:x} taken={taken} fallthrough={fall}")


def main():
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    with TARGET.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == DIGEST, "digest")
        print("node #115", DIGEST)
        elf = ELFFile(f)
        dwarf = elf.get_dwarf_info()
        eh = dwarf.eh_frame_sec
        cfi = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
        text = elf.get_section_by_name(".text")
        for addr, start, end in [(0x10f66b8, 0x231b6f0, 0x231b81f),
                                 (0x11331d0, 0x2705af0, 0x27062fc)]:
            entry = cfi._parse_entry_at(addr - eh.address)
            check(isinstance(entry, FDE) and entry["initial_location"] == start
                  and entry["address_range"] == end - start, "FDE")
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            data = f.read(end - start)
            rows = decode(data, start)
            print(f"FDE {addr:x} [{start:x},{end:x}) {len(rows)} insns")
            if start == 0x231b6f0:
                call = rows[0x231b71c]
                check((call.mnemonic, call.op_str) == ("call", "0x2705af0"), "driver")
                print(f"{call.address:x} {call.mnemonic} {call.op_str}")
    for pc, dest in [(0x2705ceb, 0x24c5ba0), (0x2705fe2, 0x24c5ba0),
                     (0x2706020, 0x2786870)]:
        check((rows[pc].mnemonic, rows[pc].op_str) == ("call", hex(dest)), "xref")
    for pc, i in rows.items():
        if any(lo <= pc <= hi for lo, hi in [
            (0x2705b41, 0x2705b4f), (0x2705baf, 0x2705bc6),
            (0x2705c59, 0x2705c63), (0x2705c87, 0x2705c9a),
            (0x2705ce3, 0x2705cf3), (0x2705d1c, 0x2705d5b),
            (0x2705e1d, 0x2705e3d), (0x2705f00, 0x2705f08),
            (0x2705f59, 0x2705f66), (0x2705f8a, 0x2705f9d),
            (0x2705fda, 0x2705ff0), (0x2706020, 0x2706020)]):
            print(f"{pc:x} {i.mnemonic} {i.op_str}")
    inspect(rows)
    # Redirect only the second ring hit to the first-hit path, in memory.
    branch = rows[0x2705fea]
    corrupt = bytearray(data)
    pos = branch.address - start + branch.imm_offset
    corrupt[pos:pos + 4] = (0x2705dc0 - branch.address - branch.size).to_bytes(
        4, "little", signed=True)
    try:
        inspect(decode(bytes(corrupt), start))
    except ValueError as exc:
        check(str(exc).startswith("edges 2705fea:"), "unexpected rejection")
        print("rejected second-hit elision", exc)
    else:
        raise ValueError("corrupt branch accepted")

    for name in ["src/lib.rs", "tests/batch_oracle.rs"]:
        print(name, hashlib.sha256((SRC / name).read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        result = subprocess.run([
            "cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
            "--manifest-path", str(SRC / "Cargo.toml"), "--target-dir", tmp,
            "--test", "batch_oracle", "second_hit_discards_certificates_and_skips_verification",
            "--", "--exact"], check=True, capture_output=True, text=True)
        check("1 passed" in result.stdout, "missing Rust regression")
        print(next(line for line in result.stdout.splitlines() if line.startswith("test second")))


if __name__ == "__main__":
    main()
