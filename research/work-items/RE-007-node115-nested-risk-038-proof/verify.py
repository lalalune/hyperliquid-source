"""Static #115 result, ownership and unwind proof. Run from repository root."""
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert sha256(target.read_bytes()).hexdigest() == digest
print("node115", digest)
stream = target.open("rb")
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"


def read(va, size):
    offset, = elf.address_offsets(va, size)
    stream.seek(offset)
    return stream.read(size)


def relative(site):
    return site + unpack_from("<i", read(site, 4))[0]


caller, guard, drop = 0x3bf4430, 0x3bf4950, 0x3cef2f0
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}


def frame(index, start, end):
    hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    assert read(hdr, 4) == bytes.fromhex("011b033b")
    key, ptr = unpack_from("<ii", read(hdr+12+8*index, 8))
    fde = hdr + ptr
    assert hdr + key == start
    back, = unpack_from("<I", read(fde+4, 4))
    cie = fde + 4 - back
    aug = read(cie+8, 17)
    if start == caller:
        assert aug.startswith(b"\x01zPLR\0\x01\x78\x10\x07\x9b") and aug[15:] == b"\x1b\x1b"
        assert read(fde+16, 1) == b"\x04"
    else:
        assert aug.startswith(b"\x01zR\0\x01\x78\x10\x01\x1b")
    assert relative(fde+8) == start
    assert unpack_from("<I", read(fde+12, 4))[0] == end-start
    body = list(md.disasm(read(start, end-start), start))
    assert body[-1].address + body[-1].size == end
    ins.update((i.address, i) for i in body)
    print(f"FDE {fde:x} [{start:x},{end:x}) instructions={len(body)}")
    return fde


f = frame(66480, caller, 0x3bf48df)
frame(66482, guard, 0x3bf4af8)
frame(67715, drop, 0x3cef31b)


def block(pc, expected):
    for op in expected.split(";"):
        i = ins[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        assert actual == op, (hex(pc), actual, op)
        print(f"{pc:x} {i.bytes.hex()} {actual}")
        pc += i.size
    return pc


def rip(pc, opcode):
    i = ins[pc]
    assert i.mnemonic == opcode and "[rip " in i.op_str
    dest = pc + i.size + i.disp
    print(f"{pc:x} {i.bytes.hex()} {opcode} {i.op_str} -> {dest:x}")
    return dest


# Independent ELF data edges, including the two different caller Locations.
slots = {0x646e978, 0x6487478, 0x64e4ea8, 0x64df4a0}
refs = {}
rela = elf.get_section_by_name(".rela.dyn")
for va, info, value in iter_unpack("<QQq", rela.data()):
    if va in slots:
        assert info == 8 and va not in refs
        refs[va] = value
        print(f"R_X86_64_RELATIVE {va:x} -> {value:x}")
for pc, call, path, line in [(0x3bf47ff, 0x3bf4806, b"l1/src/qtys/mod.rs", 835),
                             (0x3bf4a88, 0x3bf4a94, b"l1/src/qtys/impl_wei.rs", 6)]:
    loc = rip(pc, "lea")
    assert ins[pc].op_str.startswith("rsi, ")
    size, row, col = unpack_from("<QII", read(loc+8, 16))
    assert read(refs[loc], size) == path and (row, col) == (line, 1)
    print(path.decode(), row, col)
    assert rip(call, "call") == 0x64e4ea8 and refs[0x64e4ea8] == 0x4524e40

# Inspect registered placed probe without modifying any operand.
wave = Path(__file__).resolve().parent.parent / "RE-007-i3916-risk-relocations-wave1"
record, = [r for r in json.loads((wave/"comparison.json").read_text())["records"]
           if r["start"] == guard]
pos = record["placed_offset"]
probe = (wave/"placed.bin").read_bytes()[pos:pos+424]
original = read(guard, 424)
assert sha256(probe).hexdigest() == record["placed_body_sha256"]
diff = {j for j, (a, b) in enumerate(zip(probe, original)) if a != b}
fields = set()
for rel in record["relocations"]:
    j = rel["offset"]
    assert rel["width"] == 4
    fields.update(range(j, j+4))
    print(f"probe +{j:x} kind={rel['kind']} {probe[j:j+4].hex()} vs {original[j:j+4].hex()}")
assert len(diff) == 35 and diff <= fields
print("guard raw differences", len(diff), "outside fields", len(diff-fields))

block(0x3bf4441, "mov rbx, rdi")
block(0x3bf45b1, "movabs r15, 0x8000000000000001")
block(0x3bf4674, "lea rdi, [rsp + 0x10];lea rsi, [rsp + 0x30];call 0x3c6ddd0;"
      "mov rax, qword ptr [rsp + 0x10];lea rcx, [r15 - 1];mov qword ptr [rsp + 8], rcx;"
      "cmp rax, rcx;jne 0x3bf46e7")
block(0x3bf47d0, "mov rdi, r13;call 0x37c2ef0;test rax, rax;je 0x3bf481f;"
      "mov rbp, qword ptr [rdx + 8];mov rax, rbp;add rax, r15;jb 0x3bf47fd;"
      "mov rsi, qword ptr [rsp + 0x30];mov r15, rax;cmp rsi, 2;jne 0x3bf47d0;jmp 0x3bf4790")
block(0x3bf47fd, "xor edi, edi")
block(0x3bf480c, "add rbp, r15;mov rax, 0xffffffffffffffff;cmovb rbp, rax;mov rax, rbp;jmp 0x3bf47e9")
block(0x3bf481f, "mov rcx, qword ptr [rsp + 0x78];lea rdi, [rsp + 0x30];lea rdx, [rsp + 0x9c];"
      "mov rsi, r14;mov r8, r15;call 0x3bf4950")
block(0x3bf495d, "mov r14, r8;mov r15, rcx;mov rbx, rdi")
block(0x3bf4a83, "cmp r15, rax;jae 0x3bf4a56")
block(0x3bf4a8f, "xor r15d, r15d;xor edi, edi")
block(0x3bf4a9a, "cmp r14, r15;ja 0x3bf4a6d;mov qword ptr [rbx + 8], r15;xor eax, eax;"
      "mov byte ptr [rbx], al;add rsp, 0x10;pop rbx;pop r12;pop r13;pop r14;pop r15;ret")
block(0x3bf4a6d, "mov byte ptr [rbx + 1], 0x14;mov al, 1;jmp 0x3bf4aa5")
block(0x3bf483c, "cmp byte ptr [rsp + 0x30], 1;jne 0x3bf4873;movzx eax, byte ptr [rsp + 0x31];"
      "mov byte ptr [rbx + 8], al;movabs rax, 0x8000000000000001;mov qword ptr [rbx], rax;"
      "mov rax, qword ptr [rsp + 0x10];cmp rax, qword ptr [rsp + 8];jne 0x3bf4889;"
      "lea rdi, [rsp + 0x18];call 0x392e6b0;jmp 0x3bf46d2")
block(0x3bf4873, "movups xmm0, xmmword ptr [rsp + 0x10];movups xmm1, xmmword ptr [rsp + 0x20];"
      "movups xmmword ptr [rbx + 0x10], xmm1;movups xmmword ptr [rbx], xmm0;jmp 0x3bf46d2")
scale = "shl rax, 3;lea rsi, [rax + rax*4];xor edx, edx"
block(0x3bf4889, "test rax, rax;je 0x3bf46d2;mov rdi, qword ptr [rsp + 0x18];" + scale)
block(0x3bf48a7, "jmp 0x3bf46d2")
block(0x3bf46d2, "mov rax, rbx;add rsp, 0xc8;pop rbx;pop r12;pop r13;pop r14;pop r15;pop rbp;ret")
block(0x3bf48c4, "mov rbx, rax;lea rdi, [rsp + 0x10];call 0x3cef2f0;mov rdi, rbx;call 0x63f0a50")
block(drop, "mov rax, qword ptr [rdi];mov rcx, rax;neg rcx;jno 0x3cef304;add rdi, 8;"
      "jmp 0x392e6b0;jae 0x3cef31a;mov rdi, qword ptr [rdi + 8];" + scale)
block(0x3cef31a, "ret")
assert rip(0x3bf48a1, "call") == rip(0x3cef314, "jmp") == 0x64df4a0
assert refs[0x64df4a0] == 0x635de30

# Decode the call-site table using the zPLR FDE's PC-relative LSDA field.
lsda = relative(f+17)
assert lsda == 0x2f6fe0
header = read(lsda, 5)
assert header[:4] == bytes.fromhex("ff9b2901")
table = read(lsda+5, header[4])


def sites(data):
    it = iter(data)

    def uleb():
        n = 0
        for shift in range(0, 64, 7):
            byte = next(it)
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("ULEB overflow")

    rows = []
    pc = caller
    while pc < 0x3bf48df:
        start, length, pad, action = uleb(), uleb(), uleb(), uleb()
        assert caller + start >= pc and length > 0
        pc = caller + start
        landing = caller + pad if pad else 0
        assert not landing or landing in ins
        rows.append((pc, pc+length, landing, action))
        pc += length
    assert pc == 0x3bf48df and next(it, None) is None
    return rows


def check_cleanup(rows):
    for pc in (0x3bf47d3, 0x3bf4806, 0x3bf4837, 0x3bf4869, 0x3bf48a1):
        end = pc + ins[pc].size
        entry, = [(pad, action) for lo, hi, pad, action in rows if lo <= pc and end <= hi]
        expected = {0x3bf47d3: 0x3bf48c4, 0x3bf4806: 0x3bf48c4, 0x3bf4837: 0x3bf48c2}
        if entry != (expected.get(pc, 0), 0):
            raise ValueError(f"cleanup mismatch at {pc:x}")


block(0x3bf48c2, "jmp 0x3bf48c4")
print(f"LSDA {lsda:x}", header.hex(), table.hex())
rows = sites(table)
for row in rows:
    print("site %x..%x pad=%x action=%d" % row)
check_cleanup(rows)
# Redirect the guard to another valid instruction, bypassing exception save.
bad = bytearray(table)
index = table.index(bytes.fromhex("920900"))
bad[index] += 5
try:
    check_cleanup(sites(bad))
except ValueError as error:
    assert str(error) == "cleanup mismatch at 3bf4837"
    print("rejected corrupted guard landing pad", error)
else:
    raise AssertionError("corrupt LSDA accepted")

# Normal intraprocedural CFG. Calls have a fallthrough, no exceptional edges.
def dominates(start, end, goal, required):
    def reachable(skip):
        todo = [start]
        seen = set()
        while todo:
            pc = todo.pop()
            if pc == skip or pc in seen:
                continue
            assert start <= pc < end
            seen.add(pc)
            i = ins[pc]
            if i.mnemonic.startswith("j"):
                assert i.op_str.startswith("0x")
                todo.append(i.operands[0].imm)
            if pc == 0x3bf48d9:
                assert i.mnemonic == "call" and pc + i.size == end
                continue
            if i.mnemonic not in ("jmp", "ret", "ud2"):
                todo.append(pc + i.size)
        return goal in seen

    assert reachable(None) and all(not reachable(pc) for pc in required)
    print(f"normal CFG {goal:x} dominated by", *(hex(pc) for pc in required))


dominates(caller, 0x3bf48df, 0x3bf4837, [0x3bf4441, 0x3bf45b1, 0x3bf467e, 0x3bf468c, 0x3bf4778])
dominates(caller, 0x3bf48df, 0x3bf4806, [0x3bf47e7, 0x3bf47ff])
dominates(guard, 0x3bf4af8, 0x3bf4a94, [0x3bf495d, 0x3bf4963, 0x3bf4a88])
print("PASS")
