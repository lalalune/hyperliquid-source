"""Check Book.asset in the two MessagePack readers, without running the node."""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Image, SHA256, TARGET, require

# Parent, dispatch, BookOrders, fifth-field thunk, name.
BOOKS = (
    (0x1adb670, 0x55afdc, 0x17ef280, 0x2406080, 0x45a0d0, b"Perp"),
    (0x1b68ce0, 0x583950, 0x17deff0, 0x2d3b990, 0x45a114, b"Spot"),
)
NUMBER = 0x14b7aa0
NEWTYPE = 0x17d0760
SLOT = 0x64dfeb0


def load():
    data = (ROOT / TARGET).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, "node #115 digest")
    return Image(data)


def decode(image, start, length):
    require(image.fdes[start]["end"] == start + length, f"FDE at {start:#x}")
    code = {}
    cursor = start
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    for op in decoder.disasm(image.body(start, length), start):
        require(op.address == cursor, "instruction gap")
        code[cursor - start] = op
        cursor += op.size
    require(cursor == start + length, "truncated body")

    def block(offset, *expected):
        for text in expected:
            op = code.get(offset)
            require(op is not None, f"instruction at {start+offset:#x}")
            if isinstance(text, tuple):
                mnemonic, address = text
                expected_operands = ("qword ptr [rip " if mnemonic == "call" else
                                     mnemonic.split()[1] + " [rip ")
                require(op.mnemonic == mnemonic.split()[0] and
                        op.op_str.startswith(expected_operands) and
                        op.address + op.size + op.disp == address, f"RIP at {op.address:#x}")
            else:
                require((op.mnemonic + " " + op.op_str).strip() == text,
                        f"{op.address:#x} expected {text}, got {op.mnemonic} {op.op_str}")
            offset += op.size
    return block


def ro(image, address, length):
    offset = image._offset(".rodata", address)
    require(image._offset(".rodata", address + length - 1) == offset + length - 1, "rodata")
    return image.data[offset:offset + length]


def check_common(image):
    section = image.secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", image.data[section["offset"]:section["offset"] + section["size"]])
    slots = {SLOT: [], 0x64df508: []}
    for address, info, addend in entries:
        if address in slots:
            slots[address].append((info, addend))
    require(slots[SLOT] == [(8, NUMBER)], "numeric RELATIVE")
    imports = list(image._symtab(".dynsym", ".dynstr"))
    require(slots[0x64df508] == [(imports.index(("memcpy", 2, 0)) << 32 | 6, 0)], "memcpy GLOB_DAT")
    wrap = decode(image, NEWTYPE, 718)
    wrap(0, "push rbx", "sub rsp, 0x30", "mov rbx, rdi", "cmp rcx, 0xa", "jne 0x17d078b")
    marker(wrap, NEWTYPE, 0x2b, 0x10d)
    wrap(0x10d, "movzx edx, cl", "movzx ecx, al", "mov rdi, rsp", ("call", SLOT),
         "movzx ecx, byte ptr [rsp]", "mov rax, qword ptr [rsp + 8]", "cmp cl, 9",
         "jne 0x17d089a", "mov qword ptr [rbx + 8], rax", "mov byte ptr [rbx], 9",
         "mov rax, rbx", "add rsp, 0x30", "pop rbx", "ret")
    number = decode(image, NUMBER, 798)
    number(5, "movzx r8d, dl", "lea eax, [r8 - 0xc0]", "cmp eax, 0x20", "ja 0x14b7b00")
    number(0x60, "test r8d, r8d", "je 0x14b7ba6")
    number(0x106, "movzx eax, cl", "mov qword ptr [rdi + 8], rax", "jmp 0x14b7d0e")
    number(0x26e, "mov byte ptr [rdi], 9", "mov rax, rdi", "add rsp, 0x50", "pop rbx", "ret")


def marker(block, base, offset, join):
    # Trace the fresh, nonempty positive-fixint path independently at both sites.
    empty, signed = (0xab, 0xb9) if base == NEWTYPE else (0x1974, 0x7c0)
    block(offset, "movzx ecx, byte ptr [rsi + 0x20]", "movzx eax, byte ptr [rsi + 0x21]",
          "mov byte ptr [rsi + 0x20], 1", "cmp cl, 1", f"jne {base+join:#x}",
          "mov rcx, qword ptr [rsi + 0x18]", "test rcx, rcx", f"je {base+empty:#x}",
          "mov rdx, qword ptr [rsi + 0x10]", "dec rcx",
          "movzx eax, byte ptr [rdx]", "inc rdx", "mov qword ptr [rsi + 0x10], rdx",
          "mov qword ptr [rsi + 0x18], rcx", "test al, al", f"js {base+signed:#x}",
          "xor ecx, ecx", f"jmp {base+join:#x}")


def check_book(image, row):
    base, table, orders, thunk, name, market = row
    book = decode(image, base, 13855)
    book(0x11, "mov rbp, rsi", "mov rbx, rdi")
    book(0x274, "movzx eax, byte ptr [rsp + 0x291]", ("lea rcx,", table),
         "movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax")
    delta, = struct.unpack("<i", ro(image, table + 16, 4))
    require(table + delta == base + 0x371, "field 4 dispatch")
    book(0x371, "cmp qword ptr [rsp + 0x38], 0", f"jne {base+0x28a5:#x}",
         "mov rsi, qword ptr [rsp + 0x1f0]")
    book(0x290a, ("lea rax,", 0x5c9c08), "mov qword ptr [rsp + 0x1b0], rax",
         "mov qword ptr [rsp + 0x1b8], 5")
    book(0x294a, ("lea rsi,", 0x43351a))
    book(0x1cf1, "test byte ptr [rsp + 0x38], 1", f"jne {base+0x1d77:#x}",
         ("lea rax,", 0x5c9c08), "mov qword ptr [rsp + 0x250], rax", "mov qword ptr [rsp + 0x258], 5")
    book(0x1d38, ("lea rsi,", 0x4325c4))
    for at, label in [(0x5c9c08, b"asset"), (0x43351b, b"duplicate field `"),
                      (0x4325c5, b"missing field `"), (name, market), (0x5ed698, b"BookOrders")]:
        require(ro(image, at, len(label)) == label, f"literal {label!r}")
    marker(book, base, 0x385, 0x7ee)
    book(0x7ee, "movzx edx, cl", "movzx ecx, al", "mov rdi, r13", ("call", SLOT),
         "movzx r12d, byte ptr [rsp + 0x290]", "mov rax, qword ptr [rsp + 0x298]",
         "mov qword ptr [rsp + 0x3b0], rax", "cmp r12b, 9", f"jne {base+0x15f7:#x}",
         "mov eax, 1", "mov qword ptr [rsp + 0x38], rax", f"jmp {base+0x251:#x}")
    book(0x1a19, ("lea rdx,", 0x5ed698), "lea rdi, [rsp + 0x3f0]", "mov ecx, 0xa",
         "mov rsi, rbp", f"call {orders:#x}")
    book(0x1b67, "cmp r13d, 4", f"jne {base+0x1e20:#x}")
    book(0x1e20, "lea rdi, [rsp + 0x3f0]", "mov rsi, rbp", f"call {thunk:#x}",
         "movzx eax, byte ptr [rsp + 0x3f0]", "cmp al, 9", f"jne {base+0x21d6:#x}",
         "cmp r13d, 5", f"jne {base+0x23d1:#x}")
    decode(image, thunk, 17)(0, ("lea rdx,", name), "mov ecx, 4", f"jmp {NEWTYPE:#x}")
    book(0x23d1, "mov rax, qword ptr [rsp + 0x3f8]", "mov qword ptr [rsp + 0x118], rax")
    for offset, source in [(0x2160, 0x3b0), (0x2d24, 0x118)]:
        book(offset, f"mov rax, qword ptr [rsp + {source:#x}]", "mov qword ptr [rsp + 0x650], rax")
    copy = ("call", 0x64df508)
    book(0x2189, f"je {base+0x2df2:#x}")
    book(0x2df2, "lea rdi, [rsp + 0x690]", "lea rsi, [rsp + 0x540]", "mov edx, 0x120", copy)
    book(0x2e21, "lea rsi, [rsp + 0x690]", f"jmp {base+0x1056:#x}")
    book(0x2d6d, "lea rsi, [rsp + 0x568]", "lea rdi, [rsp + 0x6b8]", "mov edx, 0xf8", copy)
    book(0x2efc, "lea rsi, [rsp + 0x290]", f"jmp {base+0x1056:#x}")
    book(0x2db9, f"je {base+0x2ecd:#x}")
    book(0x2ecd, "lea rdi, [rsp + 0x290]", "lea rsi, [rsp + 0x690]", "mov edx, 0x120", copy)
    book(0x1056, "mov edx, 0x120", "mov rdi, rbx", copy)
    raw = image.body(thunk, 17).hex()
    return (f"{market.decode()} Book {base:#x} map {base+0x7f7:#x} "
            f"sequence {base+0x1e2b:#x} -> {thunk:#x} ({name:#x},4) -> {NEWTYPE:#x} stub={raw}")


def report(image):
    check_common(image)
    return "\n".join([f"Linux node #115 {SHA256}", *(check_book(image, row) for row in BOOKS),
                      "Both forms -> 0x64dfeb0 -> 0x14b7aa0, positive fixint tag 9",
                      "Book +0x110 in 0x120-byte assembly, map and sequence"])


if __name__ == "__main__":
    print(report(load()))
