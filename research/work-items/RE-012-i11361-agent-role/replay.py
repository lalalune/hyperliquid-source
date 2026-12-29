"""RE-012 #11361. Trace the node #115 fresh userRole agent response."""
from hashlib import sha256
from pathlib import Path
import json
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


def tracker_facts(kind):
    base = HERE.parent / ("RE-010-node115-agent-tracker-" + kind)
    facts = json.loads((base / "facts.json").read_text(encoding="utf-8"))
    require(facts["target"] == SHA, "tracker artifact")
    return facts


# Relate the independently checked 45-word AgentTracker restore to
# the query. See the two RE-010 verifiers in README.md.
restore = tracker_facts("restore-link")["facts"]["hops"]["upgrade"]
require(restore["check"] == {"all": True, "mismatched": [], "words": 45},
        "tracker restore")
require(restore["src"] == "A box (rdi)+0x3af0" and restore["dst"] == "B box+0x4660",
        "tracker locations")
seq = tracker_facts("sequence-form")
require(seq["data"]["names"].startswith("user_to_main_agentuser_to_extra_agentsagent_to_user"),
        "third tracker field")
paths = seq["facts"]["paths"]
require(len(paths) == 4 and all(v["output"]["all"] and v["output"]["words"] == 45 and
        v["calls"][5][1] == "0x1e30f40" for v in paths.values()), "third field decoder")
report.append("AgentTracker A+0x3af0 -> B+0x4660, 45 words, third map agent_to_user")

for slot, label in [(0x643a9e0 + 16 * 30, b"userRole"), (0x6461318, b"UserRole"),
                    (0x6461328, b"agent")]:
    kind, string = rel[slot]
    size, = struct.unpack("<Q", read(".data.rel.ro", slot + 8, 8))
    require(kind == 8 and read(".rodata", string, size) == label, "label")
    report.append(f"{slot:#x} -> {string:#x} {label.decode('ascii')}")
for va, literal in [(0x459e24, b"role"), (0x45a158, b"data"), (0x459fa4, b"user"),
                    (0x642358, b"}"), (0x455d40, b"0123456789abcdef")]:
    require(read(".rodata", va, len(literal)) == literal, "JSON literal")
    report.append(f"{va:#x} {literal.hex()}")

dispatch(0x600060, 30, 0x297652a)
dispatch(0x5fff80, 32, 0x2976597)
dispatch(0x5fff70, 0, 0x2969e7b)
dispatch(0x60014c, 0, 0x297cec8)
dispatch(0x642598, 33 - 2, 0x2f010fa)
dispatch(0x64230c, 2, 0x2ee2894)
for slot, target in [(0x6443390 + 24, 0x297cea0), (0x6442d20 + 24, 0x2978580),
                     (0x64e4d08, 0x2eabb50)]:
    require(rel[slot] == (8, target), "RELATIVE")
    report.append(f"{slot:#x} RELATIVE -> {target:#x}")

# FDE start followed by selected instruction addresses.
sites = """
29738e0 29738fe 2973988 297652a 2976534 297657c 297658a 2976597 29765a6 29765ab 29765b0 29765b9 29765c0 29765d0 29765d7 29765fe 2976608 2976610 2976618 297661e 297578e 2975c0c 2975c0f 2975c13
2969e50 2969e6b 2969e8e 2969e92 2969e96 2969e99 2969eaa 2969f15 2969f1a 2969f22 2969f28 2969f32 2969f36 2969f3a 2969f3e 2969f95 2969fb7 2969fba 2969fbf 2969fcc 2969fd1 2969fd6 2969fdb 296a0bc 296a0c1 296a0c6 296a0ca 296a0cf
297cea0 297ceb8 297ced3 297ced6 297ceda 297cede 297cf0c 297cf10 297cf14 297cf18 297cf22 297cf3e 297cfaa 297cfb3
2978580 297859c 297859f 29785a3 29785a7 29785e7 29785ee 29785f8 2978601
29c4580 29c45fa 29c4d9e
2a55500 2a55517 2a5551a 2a5551e 2a55522 2a55625 2a5562f 2a55634 2a557b7 2a557c3 2a557c6
2b7cdb0 2b7cdc4 2b7cdc7 2b7cdca 2b7cdce 2b7cdd1 2b7cdd5 2b7cddc 2b7cddf 2b7cde4 2b7cde7 2b7cde9 2b7cdec 2b7cdf0 2b7cdf4 2b7cdfa 2b7cdfc 2b7ce10 2b7ce11 2b7ce25
55fedb0 55fedd8 55fede4 55fede9 55fedec 55fedee
4716b00 4716b0b 4716b12 4716b18 4716b1c 4716b1e 4716b22 4716b26 4716b2d 4716b31 4716b36 4716b3d 4716b41 4716b45 4716b4b 4716b51 4716b53 4716b6c 4716b90 4716b98 4716b9a 4716b9e 4716ba1 4716ba3 4716ba7 4716bab 4716bae 4716bb4
2f00c30 2f00c42 2f00c52 2f010fa 2f010fe 2f01103 2f01108 2f01112
2efddf0 2efde3e 2efde41 2efe0d8
2ee27b0 2ee27b9 2ee27bc 2ee27c3 2ee27c7 2ee27ca 2ee2894 2ee28ab 2ee28c1 2ee28c8 2ee28d2 2ee28d7 2ee28e5 2ee28e8 2ee28f7 2ee2901 2ee2906 2ee290b 2ee2936 2ee293d 2ee2942
2ebd0a0 2ebd0f8 2ebd106 2ebd11c 2ebd13b 2ebd146 2ebd14a 2ebd162 2ebd170 2ebd186
2ec2940 2ec2975 2ec2998 2ec29a6 2ec29bc 2ec29db 2ec29fa
2ee2b20 2ee2b29 2ee2b3c 2ee2b52 2ee2b5c 2ee2b61 2ee2b8d
2ec45d0 2ec45e7 2ec462b 2ec4639 2ec464f 2ec466e 2ec468d 2ec4692 2ec4697 2ec469d
2ede1b0 2ede1bd 2ede1c0 2ede1da 2ede1eb 2ede1fd
2eabb50 2eabb62 2eabb77 2eabb84 2eabb87 2eabb89 2eabb95 2eabba6 2eabbaa 2eabbb6
"""

ops = {}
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
        ops[va] = insn
        dest = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = f" -> {va + insn.size + op.mem.disp:#x}"
            if insn.mnemonic == "call" and op.type == X86_OP_IMM:
                require(op.imm in bounds, f"no FDE for direct call at {va:#x}")
        report.append(f"{va:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}{dest}".rstrip())


def check_agent(code):
    def imm(va):
        arg = code[va].operands[-1]
        require(arg.type == X86_OP_IMM, f"immediate at {va:#x}")
        return arg.imm

    def disp(va):
        arg, = [op for op in code[va].operands if op.type == X86_OP_MEM]
        return arg.mem.disp

    def rip(va):
        return va + code[va].size + disp(va)

    def edge(va, mnemonic, dst):
        require(code[va].mnemonic == mnemonic and imm(va) == dst, f"edge at {va:#x}")

    require(imm(0x2969f1a) == 5 and rip(0x2969f95) == 0x6443390,
            "refresh on empty cache")
    edge(0x29785ee, "call", 0x29c4580)
    edge(0x2a55634, "call", 0x2b7cdb0)
    edge(0x2a557c6, "call", 0x2b7cdb0)
    require(disp(0x2b7cdd5) - 0x4660 == disp(0x55fedd8) - 0x3af0 == 0x90,
            "agent_to_user slot")
    edge(0x2b7cddf, "call", 0x4716b00)
    edge(0x55fede4, "call", 0x4716b00)
    edge(0x2b7cde7, "je", 0x2b7ce11)
    require(imm(0x4716bae) == 28 and disp(0x2b7cde9) == 16 and
            disp(0x2b7cdec) == 17 and disp(0x2b7cdf4) == 1 and imm(0x2b7cdfa) == 2,
            "owner payload")
    require(imm(0x2976618) == 33 and imm(0x2efe0d8) == 200, "agent response")
    edge(0x2efde41, "call", 0x2ee27b0)
    require(rip(0x2ee28c1) == 0x459e24 and rip(0x2ee28c8) == 0x6461318 and
            disp(0x2ebd146) == 16 and disp(0x2ebd14a) == 24, "role name")
    require(rip(0x2ee28f7) == 0x45a158 and rip(0x2ee2b52) == 0x459fa4 and
            imm(0x2ee28d2) == imm(0x2ee2906) == imm(0x2ee2b5c) == 4,
            "nested field names")
    edge(0x2ec29fa, "jmp", 0x2ee2b20)
    edge(0x2ee2b61, "call", 0x2ec45d0)
    require(imm(0x2ec468d) == 42 and imm(0x2ec4692) == 20 and
            code[0x2ede1bd].mnemonic == "xor" and rip(0x2ede1c0) == 0x64e4d08 and
            imm(0x2eabb62) == 0x7830 and rip(0x2eabb89) == rip(0x2eabbaa) == 0x455d40,
            "owner hex")
    require(imm(0x2ee28ab) == imm(0x2ee2b3c) == ord("{") and
            imm(0x2ee2b8d) == ord("}") and rip(0x2ee2936) == 0x642358, "braces")


check_agent(ops)
report.append("refresh hit: agent_to_user value 20 bytes, role tag 2, response tag 33, HTTP 200")
for va, field in [(0x2969f1a, "imm"), (0x29785ee, "imm"), (0x2a55634, "imm"),
                  (0x2b7cdd5, "disp"), (0x2b7cddf, "imm"), (0x2b7cde7, "imm"),
                  (0x4716bae, "imm"), (0x2b7cdec, "disp"), (0x2b7cdfa, "imm"),
                  (0x2976618, "imm"), (0x2efe0d8, "imm"), (0x2ee28c8, "disp"),
                  (0x2ee28f7, "disp"), (0x2ee2b52, "disp"), (0x2ec4692, "imm"),
                  (0x2eabb62, "imm"), (0x2ee2b8d, "imm")]:
    insn = ops[va]
    offset = getattr(insn, field + "_offset")
    require(offset > 0, "control field unavailable")
    altered = bytearray(insn.bytes)
    altered[offset] ^= 1
    replacement, = decoder.disasm(bytes(altered), va)
    try:
        check_agent({**ops, va: replacement})
    except ValueError as error:
        report.append(f"rejected {va:#x} {altered.hex()} ({error})")
    else:
        raise ValueError(f"surviving control at {va:#x}")

print("\n".join(report))
