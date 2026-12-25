"""Static #115 maintenance caller cleanup and independent peer displacement."""
import csv
import hashlib
import json
import platform
import struct
from io import BytesIO
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
stream = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
print("node115", digest, "Python", platform.python_version(), "capstone", cs.__version__,
      "pyelftools", elftools.__version__)
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
scan, leaf, peer = 0x2f063f0, 0x38b54b0, 0x448b800
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       DWARFStructs(True, 32, 8), True)


def read(section, va, size):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s.data_size - size
    stream.seek(s["sh_offset"] + off)
    return stream.read(size)


code, fdes, bodies = {}, {}, {}
with open("work/index/node-115-fde.tsv") as index:
    for row in csv.DictReader(index, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in (scan, leaf, peer, 0x635de30, 0x2ee49a0):
            continue
        va = int(row["fde_va"], 16)
        f = frames._parse_entry_at(va - eh["sh_addr"])
        end = a + f["address_range"]
        assert f["initial_location"] == a and end == int(row["end_va"], 16)
        assert (f.lsda_pointer or 0) == int(row["lsda_va"] or "0", 16)
        fdes[a] = f
        bodies[a] = read(".text", a, end - a)
        print(f"FDE {va:x} [{a:x},{end:x}) LSDA {f.lsda_pointer or 0:x}")
        if a in (scan, leaf, peer, 0x2ee49a0):
            ins = {i.address: i for i in md.disasm(bodies[a], a)}
            assert sum(i.size for i in ins.values()) == end - a
            code.update(ins)
            if a != peer:
                branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
                assert all(i.operands[0].type == cs.CS_OP_IMM and
                           i.operands[0].imm in ins for i in branches)
                print(" instructions", len(ins), "internal jumps", len(branches))
assert len(fdes) == 5 and not fdes[peer].lsda_pointer


def seq(pc, expected):
    for text in expected.split("|"):
        i = code[pc]
        assert f"{i.mnemonic} {i.op_str}".strip() == text, (hex(pc), i.op_str, text)
        print(f"{pc:x} {i.bytes.hex()} {text}")
        pc += i.size
    return pc


def rip(i):
    assert i.operands[0].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.operands[0].mem.disp


slots = {}
for addr, info, target in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if info == 8 and target in (leaf, 0x635de30, 0x4524e40, 0x6355830):
        slots.setdefault(target, []).append(addr)
assert len(slots[leaf]) == 1


def call(pc, dest):
    i = code[pc]
    assert i.mnemonic == "call" and rip(i) in slots[dest]
    print(f"{pc:x} {i.bytes.hex()} RELATIVE {rip(i):x} -> {dest:x}")


assert seq(0x2f065c1, "lea rdi, [rsp + 0x88]|lea rsi, [rsp + 0xb0]|call 0x2ee49a0|"
           "mov rax, qword ptr [rsp + 0x38]|mov rsi, rax|neg rsi|cmovs rsi, rax|"
           "lea rdi, [rsp + 0x168]") == 0x2f065ed
call(0x2f065ed, leaf)
seq(0x2f065f3, "mov rbp, rax")
seq(0x38b5592, "movzx esi, byte ptr [rcx - 8]|add esi, esi")
seq(0x38b55a6, "div rsi|sub rax, qword ptr [rcx - 0x10]|jae 0x38b55c0")
seq(0x38b55ca, "div esi|sub rax, qword ptr [rcx - 0x10]|jb 0x38b55af")
call(0x38b55b8, 0x4524e40)
seq(0x38b55be, "xor eax, eax")


def table(start, data):
    assert data[:3] == b"\xff\xff\x01" and len(data) == data[3] + 4
    consumed = BytesIO(data[4:])

    def uleb():
        value = 0
        for shift in range(0, 35, 7):
            b = consumed.read(1)[0]
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("long ULEB")

    rows = []
    while consumed.tell() < len(data) - 4:
        offset, size, pad, action = (uleb() for _ in range(4))
        lo = start + offset
        hi = lo + size
        lp = start + pad if pad else 0
        assert not action and lo in code and (not lp or lp in code)
        assert hi in code or hi == start + len(bodies[start])
        assert size and (not rows or rows[-1][1] <= lo)
        rows.append((lo, hi, lp))
    return rows


def landing(rows, pc):
    i = code[pc]
    assert i.mnemonic == "call"
    (pad,) = [lp for lo, hi, lp in rows if lo <= pc and pc + i.size <= hi]
    return pad


def lsda(a):
    va = fdes[a].lsda_pointer
    data = read(".gcc_except_table", va, 4 + read(".gcc_except_table", va, 4)[3])
    print(f"LSDA {va:x}", data.hex())
    for lo, hi, pad in table(a, data):
        print(f" [{lo:x},{hi:x}) -> {pad:x}")
    return data


inner = table(leaf, lsda(leaf))
assert landing(inner, 0x38b55b8) == 0
data = lsda(scan)


def check_edges(raw):
    rows = table(scan, raw)
    assert landing(rows, 0x2f065d1) == 0
    for pc in (0x2f065ed, 0x2f065fd, 0x2f06639, 0x2f06a48, 0x2f06aa2):
        assert landing(rows, pc) == 0x2f06adb, "pre-handoff pad"
    assert landing(rows, 0x2f068e9) == landing(rows, 0x2f06926) == 0x2f06ad9
    assert landing(rows, 0x2f069b2) == 0x2f06afc
    assert landing(rows, 0x2f069dc) == 0x2f06afa


check_edges(data)
bad = bytearray(data)
bad[12] ^= 2  # EB 0D -> E9 0D, another valid landing pad
try:
    check_edges(bad)
except AssertionError as error:
    assert str(error) == "pre-handoff pad"
    print("rejected LSDA redirect", bad.hex())
else:
    raise AssertionError("accepted early cleanup using late fields")

# Follow direct branches and ordinary call continuations, excluding EH edges.
def reachable(skip=None):
    todo, seen = [scan], set()
    while todo:
        pc = todo.pop()
        if pc == skip or pc in seen:
            continue
        seen.add(pc)
        i = code[pc]
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "ud2", "jmp"):
            todo.append(pc + i.size)
    return seen


early = {0x2f065ed, 0x2f065fd, 0x2f06639, 0x2f06a48, 0x2f06aa2}
late = {0x2f068e9, 0x2f06926, 0x2f069b2, 0x2f069dc, 0x2f06978}
assert early | late <= reachable()
assert not (early | late) & reachable(0x2f065d1)
for store in (0x2f06670, 0x2f06688):
    without = reachable(store)
    assert early <= without and not late & without
print("collector dominates all 10 sites; both saved fields dominate only late group")
cfi = fdes[scan].get_decoded().table
for pc in early | late | {0x2f06adb, 0x2f06afc, 0x2f06b14, 0x2f06b1d}:
    rule = [row["cfa"] for row in cfi if row["pc"] <= pc][-1]
    assert (rule.reg, rule.offset) == (7, 448)
print("CFA rsp+448 at 14 sites")
seq(0x2f06668, "mov rax, qword ptr [rsp + 0x88]|mov qword ptr [rsp + 0x18], rax|"
    "mov rbx, qword ptr [rsp + 0x90]|mov rdi, qword ptr [rsp + 0x98]|test rdi, rdi|"
    "mov qword ptr [rsp + 0x28], rbx|je 0x2f0699d")
seq(0x2f0695d, "mov rsi, qword ptr [rsp + 0x18]|test rsi, rsi|je 0x2f06984|"
    "shl rsi, 5|mov rdi, qword ptr [rsp + 0x28]|xor edx, edx")
seq(0x2f0699f, "mov rsi, qword ptr [rsp + 0x18]|test rsi, rsi|jne 0x2f06967|jmp 0x2f06984")
call(0x2f06978, 0x635de30)
assert seq(0x2f06ad9, "jmp 0x2f06afc|mov rbx, rax|mov rsi, qword ptr [rsp + 0x88]|"
           "test rsi, rsi|je 0x2f06b1a|mov rax, qword ptr [rsp + 0x90]|"
           "mov qword ptr [rsp + 0x28], rax|jmp 0x2f06b09|jmp 0x2f06afc|mov rbx, rax|"
           "mov rsi, qword ptr [rsp + 0x18]|test rsi, rsi|je 0x2f06b1a|"
           "shl rsi, 5|mov rdi, qword ptr [rsp + 0x28]|xor edx, edx") == 0x2f06b14
call(0x2f06b14, 0x635de30)
seq(0x2f06b1a, "mov rdi, rbx|call 0x63f0a50")
stub = next(md.disasm(read(".plt", 0x63f0a50, 6), 0x63f0a50))
assert stub.mnemonic == "jmp"
plt = elf.get_section_by_name(".rela.plt")
rel, = [r for r in plt.iter_relocations() if r["r_offset"] == rip(stub)]
name = elf.get_section(plt["sh_link"]).get_symbol(rel["r_info_sym"]).name
assert rel["r_info_type"] == 7 and name == "_Unwind_Resume"
print("PLT", stub.bytes.hex(), hex(rip(stub)), name)

# Predict one registered peer RELA field before comparing its target call.
registry = json.loads(Path("research/byte-windows/fp-risk.json").read_text())
w, = [x for x in registry["windows"] if x["start"] == peer]
src = w["source"]
raw = bytes.fromhex(Path(src["path"]).read_text())[src["offset"]:][:src["length"]]
assert hashlib.sha256(raw).hexdigest() == src["body_sha256"]
r = w["relocations"]
rels = json.loads(Path(r["path"]).read_text())
for key in r["pointer"]:
    rels = rels[key]
field, = [x for x in rels if x["offset"] == 172]
assert (field["kind"], field["width"], field["addend"]) == (9, 4, -4)
off = field["offset"]
assert raw[off-2:off] == b"\xff\x15"
expected = struct.pack("<i", slots[leaf][0] + field["addend"] - (peer + off))
actual = bodies[peer]
assert len(raw) == len(actual) and expected == actual[off:off+4]
call(peer + off - 2, leaf)
diff = [i for i, (a, b) in enumerate(zip(raw, actual)) if a != b]
assert len(diff) == 33 and set(range(off, off+4)) <= set(diff)
print("peer", w["id"], "raw", len(raw)-len(diff), "/", len(raw),
      "GOTPCREL +172", raw[off:off+4].hex(), "predicted", expected.hex(),
      "other differing bytes", len(diff)-4)

# Independent size, pointer and cleanup witnesses inside the producer.
seq(0x2ee49b4, "mov r14, rdi")
seq(0x2ee4b00, "mov qword ptr [r14], 0|mov qword ptr [r14 + 8], 8|"
    "mov qword ptr [r14 + 0x10], 0|jmp 0x2ee5467")
seq(0x2ee4c74, "mov r12, rbx|shl r12, 5")
seq(0x2ee4ca1, "mov qword ptr [rsp + 0xd8], r14|mov r14, qword ptr [rsp + 8]|mov rdi, r12")
call(0x2ee4cb1, 0x6355830)
seq(0x2ee4cb7, "test rax, rax|je 0x2ee54a9|mov rbp, rax")
seq(0x2ee4ce2, "mov qword ptr [rsp + 8], rbx|mov qword ptr [rsp + 0x10], rbp|"
    "mov qword ptr [rsp + 0x18], 1")
seq(0x2ee544d, "mov rax, qword ptr [rsp + 0x18]|mov r14, qword ptr [rsp + 0xd8]|"
    "mov qword ptr [r14 + 0x10], rax|movups xmm0, xmmword ptr [rsp + 8]|"
    "movups xmmword ptr [r14], xmm0|mov rax, r14")
seq(0x2ee54b9, "mov rbx, rax|mov rsi, qword ptr [rsp + 8]|test rsi, rsi|"
    "je 0x2ee54d7|mov rdi, qword ptr [rsp + 0x10]|shl rsi, 5|xor edx, edx")
call(0x2ee54d1, 0x635de30)
seq(0x2ee54d7, "mov rdi, rbx|call 0x63f0a50")
producer = table(0x2ee49a0, lsda(0x2ee49a0))
seq(0x2ee542b, "mov ecx, 8|mov r8d, 0x20|lea rdi, [rsp + 8]|mov rsi, r12|"
    "call 0x2ef3770|mov rbp, qword ptr [rsp + 0x10]")
assert landing(producer, 0x2ee543e) == 0x2ee54b9
print("PASS collector, maintenance, scan cleanup and peer operand")
