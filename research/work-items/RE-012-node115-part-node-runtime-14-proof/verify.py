"""Static #115 checks and offline Rust regression tests. Run from repo root."""
import csv
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
JOIN = 0x5C89400
GROW = 0x5C7F850
EXPECTED = {
    0x150BAD0: (574, "e75b8ea7d22ea6a0f0b7e9997282419194384392a39380fb8c2fd6835cf10e4c"),
    JOIN: (381, "7837b2fcf6b70ea7df96ea209f3fed66a4119d7b94ec2b12f6c0f8b4b68ecbcc"),
    GROW: (130, "5c8d35f7d410f352f31ec7d509ac689ef1b7b2894bd0ec1c54772b9687edc93d"),
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    return ins


def check_fit(ins):
    branch = ins[0x5C894A2]
    if branch.mnemonic != "jbe" or branch.operands[0].imm != 0x5C894F4:
        raise ValueError("absolute exact-fit edge changed")


def slot(i):
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    print("RE-012 #3927 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    with open("work/index/node-115-fde.tsv") as table:
        rows = {int(r["start_va"], 16): r for r in csv.DictReader(table, delimiter="\t")
                if int(r["start_va"], 16) in EXPECTED}
    ins = {}
    with TARGET.open("rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == SHA
        elf = ELFFile(f)

        def read(va, size):
            f.seek(next(elf.address_offsets(va, size)))
            return f.read(size)

        for start, (size, digest) in EXPECTED.items():
            row = rows[start]
            fde = int(row["fde_va"], 16)
            # .eh_frame uses signed pcrel sdata4 initial location and a 32-bit range.
            delta, span = struct.unpack("<iI", read(fde + 8, 8))
            assert fde + 8 + delta == start and span == size
            assert start + span == int(row["end_va"], 16)
            data = read(start, size)
            assert hashlib.sha256(data).hexdigest() == digest
            body = decode(start, data)
            print(f"FDE {fde:#x} start={start:#x} size={size} decoded={len(body)} sha256={digest}")
            ins.update(body)
        corrupt = bytearray(read(JOIN, 381))
    check_fit(ins)
    assert corrupt[0xa2] == 0x76
    corrupt[0xa2] = 0x72  # jb retains the destination but loses equality
    try:
        check_fit(decode(JOIN, corrupt))
    except ValueError as error:
        print("rejected jbe -> jb:", error)
    else:
        raise AssertionError("mutation escaped")

    assert slot(ins[0x150BB21]) == 0x64E0B58
    assert slot(ins[0x5C89444]) == slot(ins[0x5C89501]) == 0x64DF508
    relocs = subprocess.check_output(["readelf", "-Wr", TARGET], text=True)
    for addr, kind, dest in [(0x64E0B58, "RELATIVE", "5c89400"), (0x64DF508, "GLOB_DAT", "memcpy@GLIBC_2.14")]:
        line, = [line for line in relocs.splitlines() if line.startswith(f"{addr:016x} ")]
        assert "R_X86_64_" + kind in line and dest in line.split()
        print(line)
    for site in (0x5C894C4, 0x5C89540):
        assert ins[site].mnemonic == "call" and ins[site].operands[0].imm == GROW
    for addr, i in ins.items():
        if 0x150BB0C <= addr <= 0x150BB21 or JOIN <= addr < 0x5C8951C or 0x5C8952B <= addr < 0x5C8954F or GROW <= addr <= 0x5C7F8B0:
            print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    for cmd in (["rustc", "+1.95.0", "-Vv"],
                "cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-startup-path-join/Cargo.toml --target-dir work/r14build -- --nocapture --test-threads=1".split()):
        print(" ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)


if __name__ == "__main__":
    main()
