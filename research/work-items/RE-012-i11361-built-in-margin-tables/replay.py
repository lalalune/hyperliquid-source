"""RE-012 #11361. Trace the node #115 main DEX built-in marginTable response."""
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


def dispatch(table, index, expected):
    delta, = struct.unpack("<i", read(".rodata", table + 4 * index, 4))
    require(table + delta == expected, "dispatch target")
    report.append(f"{table:#x}[{index}] -> {expected:#x}")


dispatch(0x600060, 34, 0x2975a73)
dispatch(0x5fff80, 38, 0x2973bf2)
dispatch(0x642598, 36 - 2, 0x2f00dca)
for slot, target in [(0x6441a28 + 24, 0x2968470), (0x6443410 + 24, 0x29832c0),
                     (0x6442820 + 24, 0x297a7d0), (0x64e6a68, 0x446af70),
                     (0x64e6dc0, 0x3c43150), (0x64e6dc8, 0x2f138f0),
                     (0x646ea10 + 24, 0x38df550), (0x646ea10 + 32, 0x38db280),
                     (0x64fb8f0, 0x38dfb50), (0x64e5bd8, 0x44a61d0)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

for va, expected in [(0x458820, struct.pack("<4Q", 0, 8, 0, 0)),
                     (0x4599a0, struct.pack("<d", 1_000_000.0)),
                     (0x459898, bytes.fromhex("c5200000700a0000")),
                     (0x644207, b"lowerBound"), (0x644211, b"maxLeverage"),
                     (0x64421c, b"description"), (0x644227, b"marginTiers")]:
    require(read(".rodata", va, len(expected)) == expected, hex(va))
    report.append(f"{va:#x} {expected.hex()}")

# Start of each FDE followed by the selected instruction addresses.
sites = """
29738e0 29738fe 2973988 2975a73 2975a90 2975ab6 2975ac7 2973c05 29747b5 29747c2 29747d2
2968470 296858c 296859f
29832c0 298334f 298336f
297a7d0 297a843
29b4ca0 29b4d2b 29b54cc
2a51d10 2a51e99 2a51eb3 2a52260 2a5227a
297c430 297c449 297c44d 297c450 297c45f 297c465 297c46c 297c476 297c479 297c489 297c48f 297c4a0 297c5ac 297c5c1
446af70 446af81 446af84 446afee 446aff3 446aff5 446b007 446b00b
3c43150 3c4315d 3c43160 3c43162 3c43169 3c43177 3c4317b 3c43182 3c43185 3c4318a 3c43282 3c43285 3c43289 3c4328d 3c432bb
38df550 38df592 38df594 38df59f
38db280 38db2c2 38db2c4 38db2cf
38dfb50 38dfb89 38dfb90 38dfba0 38dfba5 38dfbda 38dfbde 38dfbe6 38dfc35 38dfc38 38dfc66 38dfc6e 38dfc7a 38dfc90 38dfc93 38dfca5 38dfcaf 38dfd0f 38dfd1a 38dfd24 38dfd2c 38e007b 38e0088
370dff0 370e096 370e0a4 370e0ae 370e0b1 370e0b5 370e0ba 370e0bf
2f138f0 2f138fd 2f13914 2f13945 2f1394b 2f1397e 2f13985 2f139b9 2f139bd 2f13a0f 2f13a14 2f13a17 2f13a1b 2f13a24
2ee67a0 2ee67e2 2ee67e8 2ee67ef 2ee67f8 2ee6800 2ee6809 2ee68ac 2ee68af 2ee68ca 2ee68d2 2ee68e2 2ee68e6 2ee68ee 2ee68f2 2ee68ff 2ee6c81 2ee6c90
2f00c30 2f00c42 2f00c52 2f00dca 2f00df1
2efb720 2efb771 2efb77c 2efba08
2f13b90 2f13bb0 2f13bc7 2f13bd3 2f13bdb 2f13bec 2f13bf0 2f13bfc 2f13c04 2f13c33
2ebc990 2ebca1b 2ebca52 2ebca60 2ebca76
2ec53c0 2ec544b 2ec5482 2ec548d 2ec5490 2ec549c 2ec54e6 2ec5529
2f13a70 2f13aa7 2f13ab3 2f13abb 2f13acc 2f13ad0 2f13adc 2f13ae4
2ec0710 2ec07ae 2ec07b9 2ec07bf
2ebfd30 2ebfdea
2edf980 2edf98c 2edf995 2edf9b5 2edf9db
44a61d0 44a61f6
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


def builtin_limit(code):
    # Fallthrough is the built-in edge at both unsigned comparisons.
    cmp, branch = list(decoder.disasm(code, 0))[:2]
    require((cmp.mnemonic, branch.mnemonic) == ("cmp", "jae"), "expected unsigned threshold")
    return cmp.operands[1].imm


for site in (0x297c476, 0x3c4315d):
    code = read(".text", site, 12)
    require(builtin_limit(code) == 50, hex(site))
    for altered in (49, 51):
        require(builtin_limit(code[:2] + bytes([altered]) + code[3:]) != 50, "threshold control")
report.append("both unsigned limits = 50, rejected four adjacent thresholds")
print("\n".join(report))
