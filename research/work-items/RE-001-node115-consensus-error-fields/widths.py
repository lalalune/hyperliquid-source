"""Follow two consensus error tables to their fixed-width field calls, offline."""
import csv
import hashlib
from pathlib import Path
import struct
import sys
from typing import NamedTuple

import capstone

sys.path.insert(0, "tools")
from elf_index import sections


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def pinned(path, digest):
    data = Path(path).read_bytes()
    check(hashlib.sha256(data).hexdigest() == digest, path)
    return data


elf = pinned("artifacts/node/115/hl-node",
             "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
index = pinned("work/index/node-115-fde.tsv",
               "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447")
ends = {int(row["start_va"], 16): int(row["end_va"], 16)
        for row in csv.DictReader(index.decode().splitlines(), delimiter="\t")
        if row["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def read(section, va, count):
    s = sec[section]
    delta = va - s["address"]
    check(0 <= delta <= s["size"] - count, hex(va))
    off = delta + s["offset"]
    return elf[off:off + count]


class Writer(NamedTuple):
    parent: int
    table: int
    site: int
    field: int
    escape: int
    reserve: int
    close: int
    error: int
    enum: str
    writer: str


RPC = Writer(0x5a72eb0, 0x939740, 0x5a74636, 0x4e1c250, 0x50a3510,
             0x5963a10, 0x5b2c010, 0x5a747e1, "r14", "rbx")
POOL = Writer(0x25fbb90, 0x5f0c44, 0x25fd1d7, 0x26310e0, 0x25bf330,
              0x231e050, 0x2317660, 0x25fd36d, "rbx", "r14")
NAMES = {4: "BlockAlreadyRegistered", 24: "ClientBlockTx", 28: "ClientBlockMissingTx",
         35: "AddTxDuplicate", 36: "AddTxCommitted", 37: "AddTxNotSignedAction",
         42: "BlockDuplicateTx", 44: "SignerNotValidator"}


def disassemble(start, flip):
    body = bytearray(read(".text", start, ends[start] - start))
    if start <= flip < ends[start]:
        body[flip - start] ^= 1
    code = {i.address: i for i in decoder.disasm(bytes(body), start)}
    check(sum(i.size for i in code.values()) == len(body), "decode")
    return code


def rip(i):
    check(i.reg_name(i.operands[-1].mem.base) == "rip", hex(i.address))
    return i.address + i.size + i.disp


def ancestors(code, site):
    reverse = {}
    for pc, i in code.items():
        if i.mnemonic in ("ret", "jmp") and i.op_str in ("", "rax"):
            continue
        if i.mnemonic == "call" and "[rip" in i.op_str and rip(i) == 0x64df730:
            continue  # treat panic through this slot as non-returning
        if i.mnemonic.startswith("j"):
            reverse.setdefault(int(i.op_str, 16), set()).add(pc)
        if i.mnemonic != "jmp":
            reverse.setdefault(pc + i.size, set()).add(pc)
    seen, todo = set(), [site]
    while todo:
        pc = todo.pop()
        if pc not in seen:
            seen.add(pc)
            todo.extend(reverse.get(pc, ()))
    return seen


class Cursor:
    def __init__(self, code, pc):
        self.code = code
        self.pc = pc

    def take(self, *expected):
        for text in expected:
            i = self.code.get(self.pc)
            check(i is not None, hex(self.pc))
            actual = (i.mnemonic + " " + i.op_str).rstrip()
            check(actual == text, (hex(self.pc), actual, text))
            self.pc += i.size

    def literal(self, reg, value):
        i = self.code[self.pc]
        check(i.mnemonic == "lea" and i.op_str.startswith(reg + ", [rip ")
              and not i.operands[-1].mem.index, hex(self.pc))
        check(read(".rodata", rip(i), len(value)) == value, value)
        self.pc += i.size

    def join(self):
        i = self.code[self.pc]
        if i.mnemonic == "jmp":
            self.pc = int(i.op_str, 16)

    def guard(self, w, reg, preserve=False):
        """Require the taken path to rejoin the exact fallthrough instruction."""
        self.take(f"cmp qword ptr [{reg}], rsi")
        branch = self.code[self.pc]
        slow = Cursor(self.code, int(branch.op_str, 16))
        self.take(f"je {slow.pc:#x}")
        if preserve:
            slow.take("mov r14, rdx")
        slow.take("mov edx, 1", "mov ecx, 1", "mov r8d, 1", f"mov rdi, {reg}")
        if preserve:
            slow.take("mov r15, rax")
        slow.take(f"call {w.reserve:#x}")
        if preserve:
            slow.take("mov rdx, r14", "mov rax, r15")
        slow.take(f"mov rsi, qword ptr [{reg} + 0x10]", f"jmp {self.pc:#x}")

    def append(self, reg, byte, ptr="rax"):
        self.take(f"mov {ptr}, qword ptr [{reg} + 8]",
                  f"mov byte ptr [{ptr} + rsi], {byte:#x}", "inc rsi",
                  f"mov qword ptr [{reg} + 0x10], rsi")


def arm(w, code, start, tag):
    c = Cursor(code, start)
    load = (f"mov r15, qword ptr [{w.writer}]", "mov rsi, qword ptr [r15 + 0x10]")
    c.take(*load)
    c.guard(w, "r15")
    c.append("r15", 0x7b)
    if w == RPC:
        c.take(*load)
    c.guard(w, "r15")
    c.append("r15", 0x22)
    name = NAMES[tag].encode()
    c.literal("rsi", name)
    c.join()
    c.take(f"mov edx, {len(name):#x}")
    c.join()
    c.take("mov rdi, r15", f"call {w.escape:#x}", load[1])
    c.guard(w, "r15")
    if w == POOL:
        c.take(f"inc {w.enum}")
    c.append("r15", 0x22)
    if w == RPC:
        c.take(f"inc {w.enum}", *load)
    c.guard(w, "r15")
    c.append("r15", 0x3a)
    width = 20 if tag == 44 else 32
    c.take("xorps xmm0, xmm0")
    if width == 20:
        c.take("movups xmmword ptr [rsp + 0x1a], xmm0")
    else:
        c.take("movaps xmmword ptr [rsp + 0x30], xmm0", "movaps xmmword ptr [rsp + 0x20], xmm0")
    c.take("movaps xmmword ptr [rsp + 0x10], xmm0", "movaps xmmword ptr [rsp], xmm0")
    if width == 32:
        c.take("mov word ptr [rsp + 0x40], 0")
    capacity = 2 + 2 * width
    c.take("mov rdi, rsp", f"mov esi, {capacity:#x}", f"mov ecx, {width:#x}")
    c.join()
    c.take(f"mov rdx, {w.enum}", f"mov r8, {w.writer}")
    check(c.pc == w.site, "field call")
    return f"{tag:2} {start:#x} {NAMES[tag]} +1 {width} {capacity}"


def verify(w, flip=0):
    code = disassemble(w.parent, flip)
    c = Cursor(code, w.parent)
    c.take("push r15", "push r14", "push r12", "push rbx", "sub rsp, 0x118",
           f"mov {w.writer}, rsi", f"mov {w.enum}, rdi", "movzx eax, byte ptr [rdi]")
    table = read(".rodata", w.table, 46 * 4)
    check(rip(code[c.pc]) == w.table, "table base")
    c.literal("rcx", table)
    c.take("movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax")
    reach = ancestors(code, w.site)
    arms = [w.table + offset for offset in struct.unpack("<46i", table)]
    check(all(pc in code for pc in arms), "arm boundaries")
    check({k for k, pc in enumerate(arms) if pc in reach} == set(NAMES), "tag set")
    rows = [arm(w, code, arms[k], k) for k in NAMES]

    # All incoming widths are nonzero. Check the taken empty edge is separate.
    helper = disassemble(w.field, flip)
    c = Cursor(helper, w.field)
    c.take("push r15", "push r14", "push rbx", "mov rbx, r8", "test rcx, rcx",
           f"je {w.field + 0x60:#x}", "xor r8d, r8d")
    slot = helper[c.pc]
    check(rip(slot) == 0x64e4d08 and not slot.operands[0].mem.index, "format slot")
    c.take(f"call qword ptr [rip + {slot.disp:#x}]", "mov rbx, qword ptr [rbx]",
           "mov rsi, qword ptr [rbx + 0x10]")
    c.guard(w, "rbx", preserve=True)
    c.append("rbx", 0x22, "rcx")
    c.take("mov rdi, rbx", "mov rsi, rax", f"call {w.escape:#x}", "mov rsi, qword ptr [rbx + 0x10]")
    c.guard(w, "rbx")
    c.append("rbx", 0x22)
    c.take("xor eax, eax", "pop rbx", "pop r14", "pop r15", "ret")
    check(c.pc == w.field + 0x60, "nonempty extent")

    c = Cursor(code, w.site)
    c.take(f"call {w.field:#x}", "test rax, rax", f"jne {w.error:#x}",
           f"mov rdi, qword ptr [{w.writer}]")
    c.literal("rsi", b"}")
    c.take("mov edx, 1", f"call {w.close:#x}")
    return rows


rela = sec[".rela.dyn"]
entries = read(".rela.dyn", rela["address"], rela["size"])
for slot, target in ((0x64e4d08, 0x2eabb50), (0x64df730, 0x1680e60)):
    matches = [(info, add) for pos, info, add in struct.iter_unpack("<QQq", entries) if pos == slot]
    check(matches == [(8, target)] and target in ends, "RELATIVE slot")
    print(f"{slot:#x} RELATIVE -> {target:#x}")

for writer, controls in (
    (RPC, (0x5a734a3, 0x5a734ca, 0x5a734dd, 0x5a734e2, 0x5a74c45)),
    (POOL, (0x25fc12a, 0x25fc159, 0x25fc16c, 0x25fc171, 0x25fd7e6)),
):
    print(f"{writer.parent:#x} table={writer.table:#x} site={writer.site:#x} field={writer.field:#x}")
    for start, pc in ((writer.parent, writer.site), (writer.field, writer.field)):
        sample = read(".text", pc, 16)
        print(f"FDE [{start:#x},{ends[start]:#x}) sample at {pc:#x}: {sample.hex()}")
    print("tag entry name offset width capacity")
    print(*verify(writer), sep="\n")
    print(f"slot=0x64e4d08 r8d=0 normal=0 close={writer.close:#x} excluded={writer.error:#x}")
    for va in (*controls, writer.field + 0x12, writer.field + 0x58):
        try:
            verify(writer, va)
        except ValueError:
            print(f"rejected {va:#x}")
        else:
            raise ValueError(f"missed corruption at {va:#x}")
