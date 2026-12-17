"""#11361. Check the #115 delegations selector, row collection and JSON writers offline."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, label):
    if not ok:
        raise ValueError(label)


blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
require(sha256(blob).hexdigest() == SHA, "wrong node")
elf = sections(blob)
by_name = {s["name"]: s for s in elf}
bounds = {r["start"]: r["end"] for r in eh_frame_records(blob, elf)[1]}
report = [f"Linux x86-64 node #115 {SHA}"]


def read(section, va=None, length=None):
    sec = by_name[section]
    off = 0 if va is None else va - sec["address"]
    length = sec["size"] if length is None else length
    require(0 <= off <= off + length <= sec["size"], section)
    start = sec["offset"] + off
    return blob[start:start + length]


rel = {va: (kind, add) for va, kind, add in struct.iter_unpack("<QQq", read(".rela.dyn"))}
kind, _ = rel[0x64dfb50]
idx = struct.unpack_from("<I", read(".dynsym"), 24 * (kind >> 32))[0]
require(kind & 0xffffffff == 6 and read(".dynstr")[idx:idx + 7] == b"memcmp\0", "memcmp import")
report.append("0x64dfb50 GLOB_DAT memcmp")


def dispatch(table, index, expected):
    delta, = struct.unpack("<i", read(".rodata", table + 4 * index, 4))
    require(table + delta == expected, "dispatch target")
    report.append(f"{table:#x}[{index}] -> {expected:#x}")


dispatch(0x600060, 26, 0x297695f)
dispatch(0x5fff80, 28, 0x29743a0)
dispatch(0x642598, 29 - 2, 0x2f00db4)
for slot, target in [(0x6443090 + 24, 0x2981650), (0x6442be0 + 24, 0x297a330),
                     (0x64e7098, 0x3c3ae00), (0x64e7980, 0x4221a90),
                     (0x64e4d08, 0x2eabb50), (0x64e5bd8, 0x44a61d0)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

for va, expected in [(0x641d48, b"validatoramountlockedUntilTimestamp"),
                     (0x455d40, b"0123456789abcdef"),
                     (0x459898, bytes.fromhex("c5200000700a0000")),
                     (0x451210, struct.pack("<4I", 0x43300000, 0x45300000, 0, 0)),
                     (0x450170, struct.pack("<2d", 2**52, 2**84)),
                     (0x4578b0, struct.pack("<d", 120.0))]:
    require(read(".rodata", va, len(expected)) == expected, hex(va))
    report.append(f"{va:#x} {expected.hex()}")

table = read(".rodata", 0x7cab68, 256 * 8)
unit = 1.0
for decimals, (actual,) in enumerate(struct.iter_unpack("<d", table)):
    require(actual == unit, f"scale {decimals}")
    if decimals <= 24:
        require(actual == float(10**decimals), "early scale")
    if decimals == 25:
        n = 500_000_000_000_000
        require(f"{n / actual:.10f}" == "0.0000000001" and f"{n / 1e25:.10f}" == "0.0000000000",
                "parsed literal should fail at 25 places")
        report.append(f"scale 25 {actual.hex()} versus {float(10**25).hex()}")
    unit *= 10.0
report.append(f"0x7cab68 256 successive binary64 scales {sha256(table).hexdigest()}")

# Each line gives an FDE start followed by selected instruction addresses.
# The complete .text extent is hashed before selecting the displayed lines.
sites = """
29738e0 29738fe 2973988 297695f 2976962 297696c 2976993 29769a4 29743b3 29743c1 29753f2
2981650 29816d2 29816ee
297a330 297a398
29d17a0 29d181a 29d1fbe
2a37dc0 2a37ef4 2a37f05 2a38094 2a380a5 2a382b8 2a382c0 2a382c4
2b7c2b0 2b7c2bf 2b7c2c6 2b7c2cf 2b7c2da 2b7c2e7 2b7c30f 2b7c319 2b7c324 2b7c391 2b7c398 2b7c3c0 2b7c3c7 2b7c405 2b7c40c 2b7c414 2b7c429 2b7c42d 2b7c44a 2b7c496
35bdfb0 35bdfcd 35bdff6 35be010 35be018
4551930 4551969 4551972 45519c0 4551a03 4551a0e
2a5a490 2a5a5b1 2a5a5cc 2a5a5f4 2a5a652 2a5a659
3c3ae00 3c3ae11 3c3b249 3c3b256
4221a90 4221ac9 4221ad0 4221b09 4221b11 4221b71
3c34fd0 3c352a5 3c35330 3c358b2 3c35950
4221510 4221524 422169c 42216da 42216e2 422171d 4221748 422174c 4221750 4221794 4221798 42217a0
3cc7c40 3cc7dc1 3cc7dcf 3cc7dd4 3cc7e12 3cc7f44 3cc7f4b 3cc7f6d 3cc7f90 3cc7f9a 3cc7fad 3cc7fb1 3cc7fb3 3cc7fcf
45523a0 455246c 4552474 4552477 455247e 4552486 4552491 45524b8 45524c2 45524c5
23876e0 23876ed 2387750 23877e0 23877ef 238780b 2387842 23878a1 23878a5 23878a9 23878af 23878b3
23646e0 23646f7 236470d 236472b 2364732 236475a 2364783 236478a 2364790 2364797 236479a 236479d 23647a3 23647db 23647de 23647e5 23647e8 23647f1 2364820 2364829 2364830 2364835 236483c 2364840 2364847 236484a 2364850 2364854 236485b 236492c 2364934 2364944 2364948 236494c 2364951 236495a 2364963 23649c3 2364a46 2364a4a 2364a51 2364a5e 2364a6a 2364a77 2364ab8 2364ac1 2364ad5 2364b42 2364b49 2364b4f 2364ba4 2364bad 2364bb7 2364bba 2364bc1 2364bc5 2364bcc 2364bd2 2364c2e
2f00c30 2f00c42 2f00c52 2f00db4 2f00dc3
2efbf90 2efbfe1
2eb7600 2eb7627 2eb7635 2eb7641 2eb7657 2eb7675 2eb7686 2eb768b 2eb76c5
2ed8120 2ed8157 2ed815b 2ed8167 2ed816c 2ed8181 2ed818d 2ed8192 2ed8195 2ed81a6 2ed81aa 2ed81b6 2ed81be
2ec45d0 2ec468d 2ec4692 2ec469d
2ede1b0 2ede1bd 2ede1c0
2eabb50 2eabb62 2eabb89
2ebfd30 2ebfdea
2edf980 2edf98c 2edf995 2edf9b5 2edf9db
44a61d0 44a61ea 44a61f6
2ebf720 2ebf7a7 2ebf7cc
"""

decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
for line in sites.strip().splitlines():
    start, *selected = [int(x, 16) for x in line.split()]
    end = bounds[start]
    code = read(".text", start, end - start)
    insns = {i.address: i for i in decoder.disasm(code, start)}
    require(sum(i.size for i in insns.values()) == len(code), "short decode")
    report.append(f"FDE {start:#x}..{end:#x} {sha256(code).hexdigest()}")
    for va in selected:
        insn = insns[va]
        dest = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = f" -> {va + insn.size + op.mem.disp:#x}"
            if insn.mnemonic == "call" and op.type == X86_OP_IMM:
                require(op.imm in bounds, f"no FDE for direct call at {va:#x}")
        report.append(f"{va:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}{dest}".rstrip())

print("\n".join(report))
