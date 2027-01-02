"""Static projection of #115 readback with a stable canary and disjoint buffers."""
from pathlib import Path
import contextlib
import io
import itertools
import runpy
import struct

HERE = Path(__file__).resolve().parent
option = runpy.run_path(str(HERE.parent / "spin-option/replay.py"))
pair = option["pair"]
from verify import ELFFile, TARGET, SHA, MASK, MD, read, show, imported, dest, cs, elftools


def load():
    with contextlib.redirect_stdout(io.StringIO()):
        source = option["load"]()
    print("RE-001 #3906 #115", SHA, cs.__version__, elftools.__version__)
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        code = pair.body(elf, 0x388980, 0x6370d10, 535)
        for i in code.values():
            show(i)
        for addr in [0x634b7bb, 0x634b7c9, 0x63bf6c0]:
            show(source[addr])
        lea = code[0x6370d33]
        if not (lea.address + lea.size + lea.disp == 0x64ffc98):
            raise AssertionError()
        if not (code[0x6370d3d].op_str == "rdi, qword ptr [rdx]"):
            raise AssertionError()
        if not (imported(elf, dest(code[0x6370f22])) == "__stack_chk_fail"):
            raise AssertionError()
        entries = elf.get_section_by_name(".rela.dyn").data()
        slots = [(a, t, v) for a, t, v in struct.iter_unpack("<QQq", entries)
                 if 0x64de650 <= a < 0x64de678]
        if not (slots == [(0x64de658, 8, 0x43242d), (0x64de670, 8, 0x6370d10)]):
            raise AssertionError()
        print("record", read(elf, ".data.rel.ro", 0x64de650, 40).hex())
        for row in slots:
            print("rela", struct.pack("<QQq", *row).hex())
        print("key", read(elf, ".rodata", slots[0][2], 15))
        return source, code


def project(c, value, flags, size, newlen):
    imm = lambda pc: c[pc].operands[1].imm
    dst = bytearray([0xa5] * 8)
    status = imm(0x6370d26)
    if not (flags & 4 or newlen):
        status = 0
        if flags & 3 == 3:
            data = (value & MASK).to_bytes(8, "little")
            if size == imm(0x6370d51):
                dst[:] = data
            else:
                size = min(size, imm(0x6370d80))
                status = imm(0x6370ef0)
                if size >= imm(0x6370d8f):
                    # Head and tail qwords coincide. After alignment
                    # eax = (8 - distance to next aligned word) & -8 = 0.
                    if not (size == 8):
                        raise AssertionError()
                    dst[:] = data
                elif size & imm(0x6370ed8):
                    dst[:4] = data[:4]
                    pos = size + c[0x6370f05].disp
                    dst[pos:pos+4] = data[pos:pos+4]
                elif size:
                    dst[0] = data[0]
                    if size & imm(0x6370ee8):
                        pos = size + c[0x6370f14].disp
                        dst[pos:pos+2] = data[pos:pos+2]
    return f"{status} {size} {dst[::-1].hex()}"


if __name__ == "__main__":
    source, code = load()
    cases = {}
    for token in ["0", "-1", "-2", "0x102030405060708", "077", "08", "9223372036854775807",
                  "22000000000000000000", "18446744073709551616"]:
        accepted, value, *_ = option["trace"](source, 600, token.encode()).split()
        for args in itertools.product(range(8), [*range(17), 2**32+8, MASK], [0, 1, MASK]):
            key = " ".join(map(str, (token, *args)))
            cases[key] = str(bool(int(accepted))).lower() + " " + project(code, int(value), *args)
            if token.startswith("0x") and args[0] == 3 and args[2] == 0:
                print(key, "=>", cases[key])
    for pc, byte in [(0x6370d26, 2), (0x6370d51, 7), (0x6370d80, 7),
                     (0x6370ee8, 4), (0x6370ef0, 23)]:
        raw = bytearray(code[pc].bytes)
        raw[code[pc].imm_offset] = byte
        alt = {**code, pc: next(MD.disasm(raw, pc))}
        for n in (3, 2, 7, 9):
            args = (0x102030405060708, 7 if pc == 0x6370d26 else 3, n, 0)
            if project(code, *args) != project(alt, *args):
                print("rejected", hex(pc), raw.hex(), args, project(alt, *args))
                break
        else:
            raise AssertionError(hex(pc))
    pair.probe(HERE / "probe.rs", cases)
