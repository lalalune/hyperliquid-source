"""Read-only #115 monitor and JSON object trace, from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

import capstone


def check(actual, expected):
    if actual != expected:
        raise ValueError((actual, expected))


elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
check(digest, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
print("RE-012 #3927 Linux x86-64 #115", digest, "Capstone", capstone.__version__)
relative = {a: v for a, t, v in iter_unpack("<QQq", elf[0x6BE8:0x16A8B0]) if t == 8}
for slot, target in [(0x64B87F8, 0x5A35F50), (0x64E09B8, 0x5CA4D50),
                     (0x64E0148, 0x5CDA910), (0x64E0150, 0x5CDAD40)]:
    check(relative[slot], target)
    print(f"RELATIVE {slot:x} -> {target:x}")

# Decode from unwind starts, exporting selected instructions only.
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ins = {}
for start, end in [(0x5A35F50, 0x5A39623), (0x50DCAA0, 0x50DCE19),
                   (0x5258AA0, 0x5258BB5), (0x526B810, 0x526C4B0),
                   (0x525F900, 0x525FAD9)]:
    for i in cs.disasm(elf[start - 4096:end - 4096], start):
        ins[i.address] = i
    check(i.address + i.size, end)


def raw(a):
    i = ins[a]
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return bytes(i.bytes)


def span(a, end):
    while a < end:
        a += len(raw(a))
    check(a, end)


def rip(a):
    b = raw(a)
    return a + len(b) + int.from_bytes(b[-4:], "little", signed=True)


raw(0x5A35F61)
span(0x5A36630, 0x5A3666A)
for addr, size in [(0x93AE2A, 24), (0x93AE42, 31), (0x439F00, 11), (0x91C30A, 3)]:
    print(f"{addr:x}", elf[addr:addr + size])
for a, target in [(0x5A36658, 0x93AE2A), (0x5A3665F, 0x93AE42),
                  (0x5A36FF9, 0x64E09B8), (0x5A373C8, 0x64E0148),
                  (0x5A373EF, 0x64E0150), (0x5A37AEB, 0x439F00)]:
    i = ins[a]
    check(a + i.size + i.disp, target)
raw(0x5A367F3)
span(0x5A3698D, 0x5A36996)
span(0x5A36FF0, 0x5A3702A)
raw(0x5A37311)
raw(0x5A3739B)
span(0x5A373A4, 0x5A37431)
span(0x5A37444, 0x5A37486)
raw(0x5A37486)
raw(0x5A37488)
check(rip(0x5A3748B), 0x64E1248)
for a in (0x5A374F6, 0x5A37518, 0x5A3753D, 0x5A37576, 0x5A3757C,
          0x5A38127, 0x5A38194, 0x5A381A1, 0x5A381A9, 0x5A381B1, 0x5A3764D):
    raw(a)
span(0x5A37A4D, 0x5A37A6C)
span(0x5A37A70, 0x5A37B00)
span(0x5A37B1D, 0x5A37B4B)
span(0x50DCBD0, 0x50DCBE5)
raw(0x50DCAAE)
raw(0x50DCC2E)
span(0x50DCCA4, 0x50DCCD5)
span(0x50DCCDF, 0x50DCD0F)
raw(0x5258AA5)
raw(0x5258AE9)
raw(0x526B824)
raw(0x526B8A0)
raw(0x526B8F4)
span(0x526BA3D, 0x526BA55)
span(0x526BB4C, 0x526BB5F)
table = rip(0x526BB5F)
span(0x526BB66, 0x526BB6F)
for name, target in [(b"seen_time", 0x526BB6F), (b"binary_hash", 0x526BC67),
                     (b"socially_verified", 0x526BCE8), (b"quorum_verified", 0x526BBE7)]:
    delta, = unpack_from("<i", elf, table + 4 * (len(name) - 9))
    check(table + delta, target)
    print(name.decode(), len(name), f"-> {target:x}")

span(0x526BB6F, 0x526BB90)
span(0x526BC67, 0x526BC91)
check(ins[0x526BB72].bytes[2:] + ins[0x526BB83].bytes[-1:], b"seen_time")
check(ins[0x526BC6A].bytes[2:] + ins[0x526BC7B].bytes[-3:], b"binary_hash")
span(0x526BBE7, 0x526BC1B)
check(ins[0x526BBEA].bytes[2:] + ins[0x526BBFB].bytes[3:], b"quorum_verified")
raw(0x526BCE8)
s = rip(0x526BCEC)
raw(0x526BCF4)
t = rip(0x526BCFC)
check(elf[s:s+16] + elf[t:t+16], b"socially_verified" + bytes(15))
span(0x526BD04, 0x526BD17)
raw(0x526BD9D)
raw(0x526BDA2)
for a in (0x526BBC8, 0x526BE4D, 0x526BAC5, 0x526BACE, 0x526BCC9,
          0x526BE99, 0x526BEAA, 0x526BEFB, 0x526BC48, 0x526BDD5,
          0x525F9EB, 0x525F9F0, 0x525FA65, 0x525FA67):
    raw(a)
span(0x526BE13, 0x526BE2E)
span(0x526BF23, 0x526BF41)
span(0x526C019, 0x526C03E)
for a in (0x526C249, 0x526C285, 0x526B921, 0x526B932, 0x526B93A, 0x526BAA9):
    raw(a)
raw(0x526B904)
span(0x526C358, 0x526C35D)
span(0x526BFEA, 0x526C004)
raw(0x5A37C46)
span(0x5A37C50, 0x5A37CC6)
raw(0x5A37CD3)
span(0x5A381D7, 0x5A381E5)
span(0x5A38224, 0x5A3822D)
raw(0x5A3832A)
span(0x5A38235, 0x5A3825F)
for a in (0x5A3896B, 0x5A38981, 0x5A38989, 0x5A389F1, 0x5A389F4):
    raw(a)


# Project decoded operands only. No target instructions are executed.
def operand(a, size=1):
    return int.from_bytes(ins[a].bytes[-size:], "little")


base = operand(0x5A37B27, 4)
mode = operand(0x5A37B3B, 4) - base
social = operand(0x5A38235, 4) - base
check((mode, social), (operand(0x526C000), operand(0x526BFFD)))
check(mode, operand(0x50DCD08))
check(operand(0x5A37B43), operand(0x526C358))
for a, i in ins.items():
    if 0x5A37C50 <= a <= 0x5A37CB3:
        writes = {i.reg_name(reg) for reg in i.regs_access()[1]}
        check(writes.intersection({"al", "ax", "eax", "rax"}), set())
        check(i.mnemonic == "call", False)
check(social, operand(0x50DCCE7) + 7)
check(operand(0x5A3823D, 4) - base, operand(0x526BFF1))
check(operand(0x5A36641), operand(0x5A37A89))
check(ins[0x5A37A8E].mnemonic, "jb")
check(ins[0x5A381D9].mnemonic, "je")
check([ins[a].mnemonic for a in (0x5A37C9D, 0x5A37CA1, 0x5A37CA5, 0x5A37CA9)],
      ["pcmpeqb", "pcmpeqb", "pand", "pmovmskb"])
print(f"record -> monitor quorum +{mode:#x}, social +{social:#x}")


def route(index, active, quorum, verified, mismatch=None):
    if index < active:
        return "skip"
    if verified == operand(0x526C02F):
        return "error"
    lanes = [True] * 32
    if mismatch is not None:
        lanes[mismatch] = False
    mask = sum((lanes[j] and lanes[j + 16]) << j for j in range(16))
    if mask != operand(0x5A37CAD, 4):
        return "next"
    flag = quorum & operand(0x526C03A)
    return "quorum" if flag & operand(0x5A381D7) else "deadline"


for q in (operand(0x526BA52), 0, 1):
    results = [route(7, 7, q, v) for v in (operand(0x526BA3D), 0, 1)]
    expected = "quorum" if q == 1 else "deadline"
    check(results, ["error", expected, expected])
    print("quorum", q, "social [absent,false,true]", *results)
check(route(7, 8, 1, 1), "skip")
check(route(1 << 63, 7, 1, 0), "quorum")
for j in range(32):
    check(route(7, 7, 1, 1, j), "next")
print("unsigned floor below/equal/high-bit passed, 32/32 one-byte mismatches continued")
