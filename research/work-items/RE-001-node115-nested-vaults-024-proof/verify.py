"""Offline ELF VA proof. No target loading or execution."""
import hashlib
import json
import platform
import struct
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")

node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", digest, "Python", platform.python_version(),
      "pyelftools", elftools.__version__, "Capstone", cs.__version__)
elf = ELFFile(node.open("rb"))
dwarf = elf.get_dwarf_info()
s = dwarf.eh_frame_sec
frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


peer, wrapper, vault = 0x38d2ce0, 0x38d2ef0, 0x46dba10
update, final, perm, drop = 0x5cda910, 0x5cdad40, 0x5cda380, 0x46eebb0
wanted = {peer, wrapper, vault, update, final, perm, drop}
code, lsda, cfi = {}, {}, {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines():
    if not line.startswith("0x"):
        continue
    cols = line.split("\t")
    start = int(cols[0], 16)
    if start not in wanted:
        continue
    end, addr = int(cols[1], 16), int(cols[4], 16)
    fde = frames._parse_entry_at(addr - s.address)
    if not ((fde["initial_location"], fde["address_range"]) == (start, end-start)):
        raise AssertionError()
    lsda[start] = fde.lsda_pointer
    if not (lsda[start] == (int(cols[6], 16) if cols[6] else None)):
        raise AssertionError()
    cfi[start] = fde.get_decoded().table
    body = {i.address: i for i in md.disasm(read(start, end-start), start)}
    if not (sum(i.size for i in body.values()) == end-start):
        raise AssertionError()
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            if not (i.operands[0].imm in body):
                raise AssertionError()
    code.update(body)
    print(f"FDE {addr:x} {start:x}..{end:x} insns={len(body)} LSDA={lsda[start] or 0:x}")
if not (set(lsda) == wanted):
    raise AssertionError()

slots = {}
for section in (".rela.dyn", ".rela.plt"):
    rel = elf.get_section_by_name(section)
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        kind = r["r_info_type"]
        if kind in (6, 7, 8):
            value = r["r_addend"] if kind == 8 else syms.get_symbol(r["r_info_sym"]).name
            slots[r["r_offset"]] = kind, value


def slot(i):
    op = i.operands[0]
    if not (op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address + i.size + op.mem.disp


def sequence(pc, expected):
    for token in expected.split(";"):
        i = code[pc]
        actual = (i.mnemonic + " " + i.op_str).strip().replace("qword ptr ", "")
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == cs.CS_OP_MEM:
            actual = f"{i.mnemonic} [{slot(i):#x}]"
        if not (actual == token):
            raise AssertionError((hex(pc), actual, token))
        pc += i.size
    return pc


# The prediction uses only the peer and dynamic symbol, independent of wrapper operands.
base = Path("research/work-items/RE-010-i3914-l1-shared-relocations-wave1")
row, = [r for r in json.loads((base/"comparison.json").read_text())["records"]
        if r["start"] == wrapper]
pos = row["source_offset"]
source = (base/"placed.bin").read_bytes()[pos:pos+517]
if not (hashlib.sha256(source).hexdigest() == row["source_body_sha256"]):
    raise AssertionError()
field, = [r for r in row["relocations"] if r["kind"] == 9]
if not ((field["offset"], field["width"], field["addend"]) == (264, 4, -4)):
    raise AssertionError()
if not (source[262:268] == bytes.fromhex("ff1500000000")):
    raise AssertionError()
got, = [a for a, v in slots.items() if v == (6, "memcpy")]
if not (slot(code[peer+262]) == got):
    raise AssertionError()
predicted = struct.pack("<i", got + field["addend"] - (wrapper + field["offset"]))
for start in (peer, wrapper):
    sequence(start+0xeb, "call [0x64e0148];lea r12, [rsp + 0x108];lea rsi, [rsp + 0x20];"
             f"mov edx, 0xe0;mov rdi, r12;call [{got:#x}];mov rsi, rsp;mov edx, 0x20;"
             "mov rdi, r12;call [0x64e0150]")
target = read(wrapper, 517)
diff = [n for n, (a, b) in enumerate(zip(source, target)) if a != b]
if not (diff == [61, 62, 63, 264, 265, 266, 267]):
    raise AssertionError()
if not (target[264:268] == predicted):
    raise AssertionError()
print(f"peer={peer+262:x} GLOB_DAT memcpy={got:x} GOTPCREL +264 A=-4 "
      f"predicted={predicted.hex()} observed={target[264:268].hex()}")
print("raw=510/517 diff", diff, "accounted=514/517 residual PLT32 +61",
      source[61:65].hex(), target[61:65].hex())
if not ((slots[0x64e0148], slots[0x64e0150], slots[0x64ecb70]) == (
    (8, update), (8, final), (8, perm))):
    raise AssertionError()
for owner, site in ((update, 0x5cda9d3), (final, 0x5cdae14)):
    if not (not lsda[owner]):
        raise AssertionError()
    frame = max((r for r in cfi[owner] if r["pc"] <= site), key=lambda r: r["pc"])
    if not ([(frame[n].type, frame[n].arg) for n in (14, 15)] == [
        ("OFFSET", -32), ("OFFSET", -24)]):
        raise AssertionError()
    print(f"CFI {frame['pc']:x} r14=CFA-32 r15=CFA-24 (saved locations)")
    sequence(site, "call [0x64ecb70]")
    print(f"permutation xref {site:x} -> 64ecb70 -> {perm:x}")
if not (slots[0x64df4a0] == (8, 0x635de30)):
    raise AssertionError()
resume = next(md.disasm(read(0x63f0a50, 6), 0x63f0a50))
if not (resume.mnemonic == "jmp" and slots[slot(resume)] == (7, "_Unwind_Resume")):
    raise AssertionError()


def lookup(start, data, site):
    # Omitted LPStart, omitted or indirect PC-relative type table, ULEB call sites.
    pos = 2

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            b = data[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("ULEB overflow")

    if not (data[0] == 255 and data[1] in (255, 155)):
        raise AssertionError()
    if data[1] == 155:
        uleb()
    if not (data[pos] == 1):
        raise AssertionError()
    pos += 1
    limit = uleb() + pos
    hits = []
    while pos < limit:
        lo = start + uleb()
        hi = lo + uleb()
        field_pos = pos
        offset, action = uleb(), uleb()
        if lo <= site < hi:
            if not (code[site].mnemonic == "call" and site + code[site].size <= hi):
                raise AssertionError()
            hits.append((lo, hi, start + offset if offset else 0, action, field_pos))
    if not (pos == limit):
        raise AssertionError()
    hit, = hits
    return hit


def check_pad(start, data, site, expected):
    lo, hi, pad, action, index = lookup(start, data, site)
    if not (not action and (not pad or pad in code)):
        raise AssertionError()
    if pad != expected:
        raise ValueError(f"{site:x} expected {expected:x} got {pad:x}")
    print(f"call {site:x} [{lo:x},{hi:x}) pad={pad:x} action={action}")
    return index


inner, outer = read(lsda[wrapper], 44), read(lsda[vault], 31)
print("inner", inner.hex(), "outer", outer.hex())
serializer = check_pad(wrapper, inner, 0x38d2f2c, 0x38d30c3)
absorb = check_pad(wrapper, inner, 0x38d2fdb, 0x38d30d7)
check_pad(wrapper, inner, 0x38d2ff6, 0)
check_pad(wrapper, inner, 0x38d3007, 0x38d30d7)
check_pad(vault, outer, 0x46dbaf6, 0x46dbb8a)

sequence(0x38d2f4c, "mov r14, [rsp + 0x20];mov r15, [rsp + 0x28];mov rdx, [rsp + 0x30]")
sequence(0x38d2f5b, "xorps xmm0, xmm0")
sequence(0x38d2fb8, "movaps xmmword ptr [rsp + 0x20], xmm0")
for pc, insn in code.items():
    if 0x38d2f5b <= pc < 0x38d3007:
        if not (not {cs.x86.X86_REG_R14, cs.x86.X86_REG_R15}.intersection(insn.regs_access()[1])):
            raise AssertionError()
sequence(0x38d2fd3, "lea rdi, [rsp + 0x20];mov rsi, r15;call [0x64e0148]")
sequence(0x38d30d7, "mov rbx, rax;test r14, r14;je 0x38d30ed;mov rdi, r15;mov rsi, r14;"
         "xor edx, edx;call [0x64df4a0];mov rdi, rbx;call 0x63f0a50")
sequence(0x38d30c3, "mov rbx, rax;mov rsi, [rsp + 0x20];test rsi, rsi;je 0x38d30ed;"
         "mov rdi, [rsp + 0x28];jmp 0x38d30e5")
sequence(0x46dba2c, "mov r14, [rdx + 0x20]")
sequence(0x46dba69, "mov r13, [rbp + 0x38]")
sequence(0x46dba9f, "mov [rsp + 0x50], r13;mov [rsp + 0x58], r12")
sequence(0x46dbab2, "mov [rsp + 0x38], r14;mov [rsp + 0x40], r15")
sequence(0x46dbaec, "lea rdi, [rsp + 0x78];lea rsi, [rsp + 0x10];call 0x38d2ef0")
sequence(0x46dbb8a, "mov rbx, rax;lea rdi, [rsp + 0x10];call 0x46eebb0;"
         "mov rdi, rbx;call 0x63f0a50")
if not (sequence(drop, "push rbx;mov rbx, rdi;mov rsi, [rdi + 0x28];test rsi, rsi;"
                "je 0x46eebc9;mov rdi, [rbx + 0x30];xor edx, edx;call [0x64df4a0];"
                "mov rsi, [rbx + 0x40];test rsi, rsi;je 0x46eebdf;mov rdi, [rbx + 0x48];"
                "xor edx, edx;pop rbx;jmp [0x64df4a0];pop rbx;ret") == drop + 49):
    raise AssertionError()
for a, b in [(0x38d2f4c, 0x38d2f5b), (0x38d2fd3, 0x38d300d), (0x38d30d7, 0x38d30f5),
             (0x46dbaec, 0x46dbafb), (0x46dbb8a, 0x46dbb9f), (drop, drop+49)]:
    print(f"{a:x}", read(a, b-a).hex())
print("release 64df4a0 -> 635de30; resume 63f0a50 -> _Unwind_Resume")
bad = bytearray(inner)
bad[absorb:absorb+2] = inner[serializer:serializer+2]
try:
    check_pad(wrapper, bad, 0x38d2fdb, 0x38d30d7)
except ValueError as err:
    if not (str(err) == "38d2fdb expected 38d30d7 got 38d30c3"):
        raise AssertionError()
    print("PASS corrupt update LSDA rejected:", err)
else:
    raise AssertionError("accepted serializer cleanup for update")
