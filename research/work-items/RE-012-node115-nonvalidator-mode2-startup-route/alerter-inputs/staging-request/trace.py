"""Focused #115 read-only ELF trace. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

import capstone

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise SystemExit("wrong node")
print("Linux x86-64 #115", digest, "Capstone", capstone.__version__)


def check(actual, expected):
    if actual != expected:
        raise ValueError((actual, expected))


# .eh_frame here uses PC-relative sdata4 (common zPLR CIE).
check(elf[0x103D61C], 0x1B)
for fde, first, end in [(0x13A9E30, 0x5A69E60, 0x5A6A635),
                        (0x13A1F78, 0x5A35F50, 0x5A39623),
                        (0x1053250, 0x15880C0, 0x158853A)]:
    back, delta, length = unpack_from("<IiI", elf, fde + 4)
    check((fde + 4 - back, fde + 8 + delta, length), (0x103D604, first, end - first))
    print(f"FDE {fde:#x} [{first:#x},{end:#x})")

# .data.rel.ro VA - file offset = 0x2000. Check the descriptor and relative slots.
check(unpack_from("<QQ", elf, 0x64B87E8 - 0x2000), (24, 8))
relative = {dst: add for dst, typ, add in iter_unpack("<QQq", elf[0x6BE8:0x16A8B0]) if typ == 8}
for slot, target in [(0x64E1750, 0x15D63C0), (0x64B87F8, 0x5A35F50),
                     (0x64E1378, 0x15880C0), (0x64DF6E8, 0x141E3A0)]:
    check(relative[slot], target)
    print(f"R_X86_64_RELATIVE {slot:#x} -> {target:#x}")

# .text VA - file offset = 0x1000, .rodata VA equals file offset.
def text(va, end):
    return elf[va - 0x1000:end - 0x1000]


cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start, end in [(0x5A6A41A, 0x5A6A463), (0x5A35F50, 0x5A35FE7),
                   (0x5A38A8A, 0x5A38A95), (0x15880D1, 0x1588150),
                   (0x15EBBA0, 0x15EBBB3)]:
    cursor = start
    for ins in cs.disasm(text(start, end), start):
        check(ins.address, cursor)
        print(f"{cursor:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
        cursor += ins.size
    check(cursor, end)


def rip(va, opcode):
    at = va + len(opcode)
    check(text(va, at), opcode)
    return at + 4 + unpack_from("<i", elf, at - 0x1000)[0]


check(rip(0x5A6A456, b"\x48\x8d\x0d"), 0x64B87E0)
check(rip(0x5A6A45D, b"\xff\x15"), 0x64E1750)
check(rip(0x5A35FE1, b"\xff\x15"), 0x64E1378)
check(rip(0x158810D, b"\xff\x15"), 0x64DF6E8)
check(text(0x5A35FDC, 0x5A35FE1), bytes.fromhex("418b7c2410"))
check(text(0x1588136, 0x158813C), bytes.fromhex("0fb6c3 c1e003"))
check(text(0x5A35FB6, 0x5A35FBC), bytes.fromhex("41807c241100"))
check(text(0x5A35FC6, 0x5A35FCA), bytes.fromhex("480f45d0"))
check(text(0x5A35FD8, 0x5A35FDC), bytes.fromhex("480f45f0"))
fmt = rip(0x15880FC, b"\x48\x8d\x35")
check(fmt, 0x433785)
check(elf[fmt:fmt + 10], b"\xc0\x07/active\0")
print(f"format {fmt:#x}", elf[fmt:fmt + 10].hex())
for publisher, mov, lea, expected in [
    (False, 0x5A35FBC, 0x5A35FCA, (0x93ADD8, 31, b"visor_staging_NOT_READY_FOR_USE")),
    (True, 0x5A35FC1, 0x5A35FD1, (0x93ADF7, 51, b"validator-publisher/visor_staging_NOT_READY_FOR_USE")),
]:
    check(elf[mov - 0x1000], 0xB8 if publisher else 0xBA)
    length, = unpack_from("<I", elf, mov + 1 - 0x1000)
    address = rip(lea, bytes.fromhex("488d05" if publisher else "488d35"))
    directory = elf[address:address + length]
    check((address, length, directory), expected)
    path = directory + elf[fmt + 2:fmt + 2 + elf[fmt + 1]]
    print(f"publisher={publisher} directory={address:#x}+{length} path={len(path)} {path!r}")
