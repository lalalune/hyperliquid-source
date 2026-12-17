"""Static #115 branch checks and independent Rust output comparison. MIT."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PX = ROOT / "src/node115-risk-mark-collect/px/src/pricing.rs"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def read(elf, va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    return elf.stream.read(size)


def decode(code, start):
    ins = {i.address: i for i in MD.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    return ins


def rip(i, index=-1):
    mem = i.operands[index].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


def check_mode(code):
    i = decode(code, 0x44d9060)[0x44d9232]
    if (i.mnemonic, i.op_str) != ("je", "0x44d92f7"):
        raise ValueError("zero flag no longer selects midpoint")


def inspect(elf):
    section = elf.get_section_by_name(".eh_frame")
    cfi = CallFrameInfo(io.BytesIO(section.data()), section.data_size, section["sh_addr"],
                        elf.get_dwarf_info().structs, for_eh_frame=True)
    all_ins = {}
    for va, start, size in [(0x111a3e4, 0x24e5d00, 647), (0xec2560, 0x44d9060, 1188)]:
        header = cfi._parse_entry_at(va - section["sh_addr"]).header
        assert (header.initial_location, header.address_range) == (start, size)
        code = read(elf, start, size)
        ins = decode(code, start)
        print(f"FDE {va:#x} {start:#x}+{size} instructions={len(ins)} sha256={hashlib.sha256(code).hexdigest()}")
        all_ins.update(ins)
    slot = rip(all_ins[0x24e5e57])
    rel = elf.get_section_by_name(".rela.dyn").data()
    assert [row for row in struct.iter_unpack("<QQq", rel) if row[0] == slot] == [(slot, 8, 0x44d9060)]
    print(f"GOT {slot:#x} R_X86_64_RELATIVE -> 0x44d9060")
    check_mode(code)
    bad = bytearray(code)
    bad[0x44d9233 - start] ^= 1
    try:
        check_mode(bad)
    except ValueError as exc:
        print("rejected JE -> JNE at 0x44d9232:", exc)
    else:
        raise AssertionError("accepted inverted branch")
    for addr, i in all_ins.items():
        if 0x24e5e44 <= addr <= 0x24e5e80 or 0x44d906e <= addr <= 0x44d9129 or (
            0x44d91d7 <= addr <= 0x44d9470 or addr in (0x44d9140, 0x44d9482, 0x44d9484,
            0x44d9486, 0x44d9493, 0x44d94df, 0x44d94e8)):
            print(f"{addr:x} {i.mnemonic} {i.op_str}")
    for addr in (0x44d90fb, 0x44d9279, 0x44d934a):
        assert rip(all_ins[addr]) == 0x7bb520
    scales = struct.unpack("<7d", read(elf, 0x7bb520, 56))
    assert scales == tuple(10**i for i in range(7))
    constants = [struct.unpack("<d", read(elf, rip(all_ins[a]), 8))[0]
                 for a in (0x44d9388, 0x44d93ac, 0x44d941a, 0x44d9443, 0x44d944f)]
    assert constants == [0.5, -1.0, 100.0, -0.5, 0.5]
    print("scales", scales, "midpoint, offset, divisor, limits", constants)
    def pair(addr):
        return struct.unpack("<QQ", read(elf, rip(all_ins[addr]), 16))

    # Scalar punpckldq interleaves the two halves with exponent dwords.
    tags = struct.unpack("<II", read(elf, rip(all_ins[0x44d90da]), 8))
    biases = pair(0x44d90e2)
    assert tuple(tag << 32 for tag in tags) == biases == pair(0x44d925e)
    assert rip(all_ins[0x44d9252]) == rip(all_ins[0x44d90da])
    # Packed midpoint conversion subtracts the combined bias from the high lane first.
    masks, lows, highs, combined = map(pair, (0x44d9318, 0x44d9324, 0x44d9331, 0x44d9339))
    assert masks == (0xffffffff,) * 2
    assert lows == (biases[0],) * 2 and highs == (biases[1],) * 2
    assert pair(0x44d92b0)[0] == 1 << 63
    assert pair(0x44d936a) == (0x7fdfffffffffffff,) * 2
    print("u64 conversion tags", tags, "packed bias", hex(combined[0]))

    def double(bits):
        return struct.unpack("<d", struct.pack("<Q", bits))[0]

    def convert(n, lane=None):
        lo = double(biases[0] | (n & masks[0]))
        hi = double(biases[1] | (n >> 32))
        if lane is None:
            return (hi - double(biases[1])) + (lo - double(biases[0]))
        return (hi - double(combined[lane])) + lo

    return scales, constants, convert


def compare(scales, constants, convert):
    half, offset, divisor, low, high = constants
    rows = []
    expected = []
    maximum = 2**64 - 1
    for digits in range(7):
        for mode in (0, 1):
            for member in (0, 1):
                for oracle, a, b in [
                    (0, 100, 110), (100, 0, 110), (100, 90, 0),
                    (100, 90, 130), (100, 130, 90), (100, 10, 20),
                    (100, 150, 150), (100, 151, 151), (100, 200, 220),
                    (1, maximum, maximum), (maximum, 1, 2),
                    (2**53 + 1, 2**53 + 3, 2**53 + 7), (7, 11, 13)
                ]:
                    rows.append(f"{digits} {mode} {member} {oracle} {a} {b}")
                    if not (oracle and a and b):
                        expected.append("none")
                        continue
                    scale = scales[6 - digits]
                    ref = convert(oracle) / scale
                    x = convert(a, None if mode else 0) / scale
                    y = convert(b, None if mode else 1) / scale
                    if mode:
                        v = (max(x - ref, 0.) - max(-(y - ref), 0.)) / ref
                    else:
                        v = (y + x) * half / ref + offset
                    if member:
                        v /= divisor
                    bits = struct.pack(">d", min(high, max(low, v))).hex()
                    expected.append(f"{bits} {a} {b}")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes"]
    print(subprocess.check_output(rust[:2] + ["--version"], text=True).strip())
    print("pricing.rs sha256", hashlib.sha256(PX.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libpricing.rlib"
        exe = Path(tmp) / "probe"
        subprocess.run(rust + ["--crate-type=rlib", PX, "-o", lib], check=True)
        subprocess.run(rust + [Path(__file__).with_name("probe.rs"), "--extern",
                               f"pricing={lib}", "-o", exe], check=True)
        actual = subprocess.check_output([exe], input="\n".join(rows), text=True).splitlines()
    assert len(actual) == len(expected)
    for row, got, want in zip(rows, actual, expected):
        assert got == want, (row, got, want)
    print(f"{len(rows)} exact results including {expected.count('none')} absent")
    for n in (3, 4, 8, 21, 29, 30, 34, 47):
        print(rows[n], "=>", actual[n])


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print("RE-007 #3916", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    with TARGET.open("rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == SHA
        f.seek(0)
        compare(*inspect(ELFFile(f)))
