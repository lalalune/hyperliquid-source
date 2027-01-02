"""RE-001 #3906. Static successor and operand checks, no target execution."""
import hashlib
from pathlib import Path

import capstone as cs

ELF = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1509B70, 0x150ACF5
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def successor(ins, zero):
    """Resolve a reviewed JE/JNE given the preceding test's zero flag."""
    if not (ins.mnemonic in ("je", "jne")):
        raise AssertionError()
    if zero == (ins.mnemonic == "je"):
        return ins.operands[0].imm
    return ins.address + ins.size


def check(body, report=False):
    code = {i.address: i for i in decoder.disasm(body, START)}
    if not (len(code) == 861 and sum(i.size for i in code.values()) == END - START):
        raise AssertionError()
    for inc, fallback, va in ((0x1509FB3, 0x1509FB6, 0x1509FBD),
                              (0x150A197, 0x150A19A, 0x150A1A1)):
        if not (code[inc].mnemonic == "inc"):
            raise AssertionError()
        if not (code[fallback].operands[1].imm == -1):
            raise AssertionError()
        if not (code[va].mnemonic == "cmovne"):
            raise AssertionError(hex(va))
    if not (code[0x1509FC1].operands[0].mem.disp == 0x180):
        raise AssertionError()
    if not (code[0x150A1A5].operands[0].mem.disp == -0x28):
        raise AssertionError()
    for va in (0x150A079, 0x150A17A, 0x150A394):
        if not (code[va].operands[1].mem.disp == code[0x1509F7C].operands[0].mem.disp):
            raise AssertionError()
    for va in (0x150A3D7, 0x150A3F2, 0x150A8CA):
        if not (code[va].operands[0].mem.disp == code[0x1509D85].operands[0].mem.disp):
            raise AssertionError()
    if not (code[0x150A399].op_str == "dl, dl"):
        raise AssertionError()
    if not (successor(code[0x150A39B], True) == 0x150A3F2):
        raise AssertionError("zero helper")
    if not (successor(code[0x150A39B], False) == 0x150A39D):
        raise AssertionError("nonzero helper")
    if not (code[0x150A3B2].operands[0].imm == code[0x1509C3A].operands[0].imm == 0x15550F0):
        raise AssertionError()
    for long in (False, True):
        normal = successor(code[0x150A3F7], not long)
        if not (normal == (0x150A3FD if long else 0x150A610)):
            raise AssertionError("normal route")
        for branch, load in ((0x150A3DC, 0x150A3CF), (0x150A8CF, 0x150A7F2)):
            dest = successor(code[branch], not long)
            if not (dest == (0x150A8D5 if long else 0x150A3E2)):
                raise AssertionError(hex(branch))
            clear = code[dest]
            if not (clear.operands[0].size == 4 and clear.operands[1].imm == 0):
                raise AssertionError()
            if not (clear.operands[0].mem.disp == (-0x30 if long else -0x18)):
                raise AssertionError("date")
            tail = dest + clear.size
            if not long:
                if not (code[load].operands[1].mem.disp == code[0x1509DA6].operands[0].mem.disp):
                    raise AssertionError()
                store = code[tail]
                if not (store.op_str == "qword ptr [rsi - 8], r11"):
                    raise AssertionError("restore")
                tail += store.size
            if not (code[tail].mnemonic == "jmp" and code[tail].operands[0].imm == 0x150A8F1):
                raise AssertionError()
            if report:
                print(f"long={int(long)} AL=0 -> {normal:#x}, AL!=0 via {branch:#x} -> {dest:#x}")
    # Pairs of stack writes and later reads / address calculations.
    for write, read, offset in ((0x1509DA6, 0x150A610, 0x110),
                                (0x150A618, 0x150A6D8, 0x180),
                                (0x150A6E0, 0x150A73C, 0x188)):
        if not (code[write].operands[0].mem.disp == offset):
            raise AssertionError(hex(write))
        if not (code[read].operands[1].mem.disp == offset):
            raise AssertionError(hex(read))
    if not (code[0x150A744].operands[0].mem.disp == 0xA0):
        raise AssertionError()
    if not (code[0x150A762].operands[1].mem.disp == 0x70):
        raise AssertionError()
    for va, target in ((0x150A6B9, 0x44D458), (0x150A75B, 0x4399C8)):
        i = code[va]
        if not (va + i.size + i.operands[1].mem.disp == target):
            raise AssertionError("template")
    if report:
        for va in (0x1509F76, 0x1509F7C, 0x1509FA4, 0x1509FBD, 0x1509FC1,
                   0x150A18F, 0x150A1A1, 0x150A1A5, 0x150A1B8, 0x150A1C0,
                   0x150A399, 0x150A39B, 0x150A3B2, 0x150A3CF, 0x150A3DC,
                   0x150A3E2, 0x150A3E9, 0x150A3F7, 0x150A610, 0x150A618,
                   0x150A6B9, 0x150A6D8, 0x150A6E0, 0x150A73C, 0x150A744,
                   0x150A75B, 0x150A767, 0x150A7F2, 0x150A8CF, 0x150A8D5):
            i = code[va]
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires Python assertions")
    image = ELF.read_bytes()
    if not (hashlib.sha256(image).hexdigest() == SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", SHA, "Capstone", cs.__version__)
    for addr, marker in ((0x4399C8, b"n_logs_swallowed"), (0x44D458, b"not alerting")):
        template = image[addr:image.index(0, addr) + 1]
        if not (marker in template):
            raise AssertionError()
        print(hex(addr), repr(template))
    body = bytearray(image[START - 0x1000:END - 0x1000])
    for lo, hi in ((0x1507F21, 0x1507F2A), (0x150802E, 0x150803C),
                   (0x1508A57, 0x1508A5D), (0x154CE54, 0x154CE5F),
                   (0x154CFBE, 0x154CFD1)):
        for i in decoder.disasm(image[lo - 0x1000:hi - 0x1000], lo):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    check(body, True)
    for va in (0x1509FBF, 0x150A1A3, 0x150A39B, 0x150A3DD, 0x150A3E4,
               0x150A3EC, 0x150A3F8, 0x150A614, 0x150A6DC, 0x150A740,
               0x150A75E, 0x150A8D0):
        changed = body.copy()
        changed[va - START] ^= 1
        try:
            check(changed)
        except AssertionError as error:
            print(f"rejected {va:#x} xor 1: {error}")
        else:
            raise AssertionError(f"missed change at {va:#x}")
