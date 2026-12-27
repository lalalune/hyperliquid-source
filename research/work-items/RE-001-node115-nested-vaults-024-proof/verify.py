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

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Python 3.12.3 pyelftools 0.32 Capstone 5.0.7', 'FDE 121e96c 38d2ce0..38d2ee5 insns=105 LSDA=2d0738', 'FDE 121e9b0 38d2ef0..38d30f5 insns=105 LSDA=2d076c', 'FDE 12bcdf0 46dba10..46dbb9f insns=105 LSDA=348410', 'FDE ef8164 46eebb0..46eebe1 insns=17 LSDA=0', 'FDE fe5558 5cda380..5cda902 insns=354 LSDA=0', 'FDE fe55a4 5cda910..5cdad3a insns=269 LSDA=0', 'FDE fe55f0 5cdad40..5cdb03d insns=171 LSDA=0', 'peer=38d2de6 GLOB_DAT memcpy=64df508 GOTPCREL +264 A=-4 predicted=0cc5c002 observed=0cc5c002', 'raw=510/517 diff [61, 62, 63, 264, 265, 266, 267] accounted=514/517 residual PLT32 +61 00000000 3f1d9000', 'CFI 5cda91b r14=CFA-32 r15=CFA-24 (saved locations)', 'permutation xref 5cda9d3 -> 64ecb70 -> 5cda380', 'CFI 5cdad51 r14=CFA-32 r15=CFA-24 (saved locations)', 'permutation xref 5cdae14 -> 64ecb70 -> 5cda380', 'inner ff9b2d01272f12d30300e3010ee70300f1011b00008c0211e70300910328bb0300be030dcd0301cb033a0000 outer ffff011b00dc010000dc010ffa0200eb01610000cc020edc0200da02350000', 'call 38d2f2c [38d2f1f,38d2f31) pad=38d30c3 action=0', 'call 38d2fdb [38d2fd3,38d2fe1) pad=38d30d7 action=0', 'call 38d2ff6 [38d2fe1,38d2ffc) pad=0 action=0', 'call 38d3007 [38d2ffc,38d300d) pad=38d30d7 action=0', 'call 46dbaf6 [46dbaec,46dbafb) pad=46dbb8a action=0', '38d2f4c 4c8b7424204c8b7c2428488b542430', '38d2fd3 488d7c24204c89feff1567d1c0024c8da42408010000488d742420bae00000004c89e7ff150cc5c0024889e6ba200000004c89e7ff1543d1c002', '38d30d7 4889c34d85f6740e4c89ff4c89f631d2ff15b3c3c0024889dfe85bd9b102', '46dbaec 488d7c2478488d742410e8f5731fff', '46dbb8a 4889c3488d7c2410e8193001004889dfe8b14ed101', '46eebb0 534889fb488b77284885f6740c488b7b3031d2ff15d708df01488b73404885f6740d488b7b4831d25bff25c108df015bc3', 'release 64df4a0 -> 635de30; resume 63f0a50 -> _Unwind_Resume', 'PASS corrupt update LSDA rejected: 38d2fdb expected 38d30d7 got 38d30c3']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise SystemExit("run without -O")

node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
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
    assert len(data) == size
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
    assert (fde["initial_location"], fde["address_range"]) == (start, end-start)
    lsda[start] = fde.lsda_pointer
    assert lsda[start] == (int(cols[6], 16) if cols[6] else None)
    cfi[start] = fde.get_decoded().table
    body = {i.address: i for i in md.disasm(read(start, end-start), start)}
    assert sum(i.size for i in body.values()) == end-start
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in body
    code.update(body)
    print(f"FDE {addr:x} {start:x}..{end:x} insns={len(body)} LSDA={lsda[start] or 0:x}")
assert set(lsda) == wanted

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
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def sequence(pc, expected):
    for token in expected.split(";"):
        i = code[pc]
        actual = (i.mnemonic + " " + i.op_str).strip().replace("qword ptr ", "")
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == cs.CS_OP_MEM:
            actual = f"{i.mnemonic} [{slot(i):#x}]"
        assert actual == token, (hex(pc), actual, token)
        pc += i.size
    return pc


# The prediction uses only the peer and dynamic symbol, independent of wrapper operands.
base = Path("research/work-items/RE-010-i3914-l1-shared-relocations-wave1")
row, = [r for r in json.loads((base/"comparison.json").read_text())["records"]
        if r["start"] == wrapper]
pos = row["source_offset"]
source = (base/"placed.bin").read_bytes()[pos:pos+517]
assert hashlib.sha256(source).hexdigest() == row["source_body_sha256"]
field, = [r for r in row["relocations"] if r["kind"] == 9]
assert (field["offset"], field["width"], field["addend"]) == (264, 4, -4)
assert source[262:268] == bytes.fromhex("ff1500000000")
got, = [a for a, v in slots.items() if v == (6, "memcpy")]
assert slot(code[peer+262]) == got
predicted = struct.pack("<i", got + field["addend"] - (wrapper + field["offset"]))
for start in (peer, wrapper):
    sequence(start+0xeb, "call [0x64e0148];lea r12, [rsp + 0x108];lea rsi, [rsp + 0x20];"
             f"mov edx, 0xe0;mov rdi, r12;call [{got:#x}];mov rsi, rsp;mov edx, 0x20;"
             "mov rdi, r12;call [0x64e0150]")
target = read(wrapper, 517)
diff = [n for n, (a, b) in enumerate(zip(source, target)) if a != b]
assert diff == [61, 62, 63, 264, 265, 266, 267]
assert target[264:268] == predicted
print(f"peer={peer+262:x} GLOB_DAT memcpy={got:x} GOTPCREL +264 A=-4 "
      f"predicted={predicted.hex()} observed={target[264:268].hex()}")
print("raw=510/517 diff", diff, "accounted=514/517 residual PLT32 +61",
      source[61:65].hex(), target[61:65].hex())
assert (slots[0x64e0148], slots[0x64e0150], slots[0x64ecb70]) == (
    (8, update), (8, final), (8, perm))
for owner, site in ((update, 0x5cda9d3), (final, 0x5cdae14)):
    assert not lsda[owner]
    frame = max((r for r in cfi[owner] if r["pc"] <= site), key=lambda r: r["pc"])
    assert [(frame[n].type, frame[n].arg) for n in (14, 15)] == [
        ("OFFSET", -32), ("OFFSET", -24)]
    print(f"CFI {frame['pc']:x} r14=CFA-32 r15=CFA-24 (saved locations)")
    sequence(site, "call [0x64ecb70]")
    print(f"permutation xref {site:x} -> 64ecb70 -> {perm:x}")
assert slots[0x64df4a0] == (8, 0x635de30)
resume = next(md.disasm(read(0x63f0a50, 6), 0x63f0a50))
assert resume.mnemonic == "jmp" and slots[slot(resume)] == (7, "_Unwind_Resume")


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

    assert data[0] == 255 and data[1] in (255, 155)
    if data[1] == 155:
        uleb()
    assert data[pos] == 1
    pos += 1
    limit = uleb() + pos
    hits = []
    while pos < limit:
        lo = start + uleb()
        hi = lo + uleb()
        field_pos = pos
        offset, action = uleb(), uleb()
        if lo <= site < hi:
            assert code[site].mnemonic == "call" and site + code[site].size <= hi
            hits.append((lo, hi, start + offset if offset else 0, action, field_pos))
    assert pos == limit
    hit, = hits
    return hit


def check_pad(start, data, site, expected):
    lo, hi, pad, action, index = lookup(start, data, site)
    assert not action and (not pad or pad in code)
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
        assert not {cs.x86.X86_REG_R14, cs.x86.X86_REG_R15}.intersection(insn.regs_access()[1])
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
assert sequence(drop, "push rbx;mov rbx, rdi;mov rsi, [rdi + 0x28];test rsi, rsi;"
                "je 0x46eebc9;mov rdi, [rbx + 0x30];xor edx, edx;call [0x64df4a0];"
                "mov rsi, [rbx + 0x40];test rsi, rsi;je 0x46eebdf;mov rdi, [rbx + 0x48];"
                "xor edx, edx;pop rbx;jmp [0x64df4a0];pop rbx;ret") == drop + 49
for a, b in [(0x38d2f4c, 0x38d2f5b), (0x38d2fd3, 0x38d300d), (0x38d30d7, 0x38d30f5),
             (0x46dbaec, 0x46dbafb), (0x46dbb8a, 0x46dbb9f), (drop, drop+49)]:
    print(f"{a:x}", read(a, b-a).hex())
print("release 64df4a0 -> 635de30; resume 63f0a50 -> _Unwind_Resume")
bad = bytearray(inner)
bad[absorb:absorb+2] = inner[serializer:serializer+2]
try:
    check_pad(wrapper, bad, 0x38d2fdb, 0x38d30d7)
except ValueError as err:
    assert str(err) == "38d2fdb expected 38d30d7 got 38d30c3"
    print("PASS corrupt update LSDA rejected:", err)
else:
    raise AssertionError("accepted serializer cleanup for update")
