"""Storage point-read error receiver and conditional pathname exclusions."""
from collections import defaultdict
import struct

from tables import flow, require, only, via_rip, detail, sha


# These are incoming xrefs, checked over the whole image before using any one caller.
USERS = {
    0x2A191E0: [(0x2A0BF50, 0x13E), (0x2A26D40, 0x545)],
    0x17041E0: [(0x1705060, 0xEA), (0x1705060, 0x109)],
    0x4E4A960: [(0x4E35990, 0xCE), (0x4E35990, 0x17B)],
    0x4E4AC70: [(0x4E35C10, 0xCE), (0x4E35C10, 0x17B)],
    0x4E4AF80: [(0x4E35E90, 0xDD), (0x4E35E90, 0x1A9)],
    0x4E4B3F0: [(0x4E363C0, 0xDD), (0x4E363C0, 0x1A9)],
    0x4E35990: [(0x4E4A740, 0x99), (0x4E4A740, 0x139)],
    0x4E35C10: [(0x4E46E40, 0x99), (0x4E46E40, 0x139)],
    0x4E35E90: [(0x4E49960, 0x99), (0x4E49960, 0x139)],
    0x4E363C0: [(0x4E45A30, 0x99), (0x4E45A30, 0x139)],
    0x4E45A30: [(0x5485F80, 0xCB)],
    0x4E49960: [(0x5485A60, 0xCB)],
    0x4E4A740: [(0x5A04E40, 0x1310), (0x5A6DD30, 0x188)],
    0x4E46E40: [(0x5A06600, 0x13A5)],
}


class Trace:
    def __init__(self, x):
        self.x = x
        self.instructions = defaultdict(dict)
        self.decoded = {}
        self.edges = []
        self.literals = {}

    def get(self, a, offset):
        if a not in self.decoded:
            self.decoded[a] = {i.address-a: i for i in self.x.b.decode(a)}
            self.x.record(a)
        i = self.decoded[a][offset]
        self.instructions[hex(a)][hex(offset)] = f"{i.mnemonic} {i.op_str}".strip()
        return i

    def check(self, a, instructions):
        for offset, text in instructions.items():
            i = self.get(a, offset)
            if isinstance(text, int):
                require(i.mnemonic == "call" and self.x.b.dest(i) == text, f"callee {a+offset:#x}")
            else:
                require(f"{i.mnemonic} {i.op_str}".strip() == text, f"{a+offset:#x} expected {text}")

    def span(self, a, first, last):
        self.get(a, first)
        self.get(a, last)
        for off in self.decoded[a]:
            if first <= off <= last:
                self.get(a, off)

    def reference(self, a, offset, reg, addr, literal=None):
        i = self.get(a, offset)
        dest = via_rip(i)
        if i.mnemonic == "mov":
            dest = self.x.rel[dest]
        require(i.mnemonic in ("lea", "mov") and i.op_str.startswith(reg + ", ") and dest == addr,
                f"RIP reference {a+offset:#x}")
        if literal is not None:
            self.literal(addr, literal)

    def literal(self, addr, raw):
        require(self.x.b.read(".rodata", addr, len(raw)) == raw, f"literal {addr:#x}")
        self.literals[hex(addr)] = raw.hex()

    def lsda(self, a, call, pad, action=0):
        i = self.get(a, call)
        row = only(r for r in self.x.elf.frame(a)["sites"] if r[0] <= call < r[0]+r[1])
        require(i.mnemonic == "call" and tuple(row[2:]) == (pad, action), "landing pad")
        self.edges.append([hex(a+call), hex(a+pad), action])

    def users(self):
        for dest, named in USERS.items():
            require(self.x.users[dest] == [(a, off, "call") for a, off in named], "incoming references")
            for a, off in named:
                self.check(a, {off: dest})

    def report(self):
        return dict(instructions=dict(self.instructions), literals=self.literals, unwind=self.edges,
                    users={hex(k): [hex(a+off) for a, off in callsites] for k, callsites in USERS.items()})


def combine_bytes(low, middle, high):
    # Two four-byte transfers overlap on byte 4. Require independence of store order.
    require(middle[-1] == high[0], "overlapping byte")
    return low + middle[:3] + high


def point(t):
    # Output from a Join failure is constructed strictly after the poll operation.
    a = 0x2A191E0
    t.check(a, {0x14: "mov r14, rdi", 0x184: "lea rdi, [rsp + 0x90]", 0x18F: 0x2E4B3D0,
                0x194: "mov r12, qword ptr [rsp + 0x90]", 0x19C: "cmp r12, 4",
                0x1A0: "jne 0x2a19394", 0x1A6: "mov qword ptr [r14], 3",
                0x21F: "cmp r12d, 3", 0x223: "jne 0x2a1945c",
                0x256: 0x29B0880, 0x25B: "mov r13, rax", 0x269: "mov r15d, 2",
                0x26F: "mov r12d, 2", 0x278: "jne 0x2a19491", 0x27A: "jmp 0x2a1949d",
                0x2B7: 0x635DE30, 0x2BD: "mov qword ptr [r14], r12",
                0x2C0: "mov qword ptr [r14 + 8], r15", 0x2C4: "mov qword ptr [r14 + 0x10], r13"})
    t.span(a, 0x1B4, 0x27A)
    t.lsda(a, 0x18F, 0x363)
    t.lsda(a, 0x256, 0x33E)
    a = 0x29B0880
    t.span(a, 0, 0x8F)
    t.reference(a, 0x2D, "rdi", 0x4304A5, b"\xc0\x02: \xc0\0")
    t.check(a, {0x34: "mov rsi, rsp", 0x37: 0x2A02770, 0x3C: "mov r14, rax",
                0x57: "call rax", 0x83: "mov rax, r14"})
    t.lsda(a, 0x37, 0xC5)
    t.lsda(a, 0x57, 0x90)
    t.span(0x2A02770, 0, 0x35)
    t.check(0x2A02770, {0: "mov rdx, rsi", 6: "test dl, 1", 9: "jne 0x2a0279c",
                        0x18: 0x141E3A0, 0x21: 0x2A02000, 0x35: "jmp 0x2a02070"})
    t.span(0x2A02000, 0, 0x4F)
    t.check(0x2A02000, {0x18: 0x5C8AFB0, 0x41: 0x2A020B0})
    t.check(0x2A02070, {0x24: 0x2A02480})
    for name, ctor, drop in (("0x6444bb8", 0x2A020B0, 0x2A01A40), ("0x6444be8", 0x2A02480, 0x2A01850)):
        row = t.x.tables[name]
        require(only(row["constructors"])["start"] == hex(ctor) and row["methods"][0] == hex(drop),
                "format branch")
    # First observer. Keep the split/overlapping representation of the pointer.
    a = 0x2A0BF50
    t.span(a, 0x133, 0x18A)
    t.span(a, 0x201, 0x229)
    t.span(a, 0x27A, 0x2C5)
    t.check(a, {0x14: "mov r14, rdi", 0x133: "lea rdi, [rsp + 0xf8]", 0x143: "mov r12, qword ptr [rsp + 0xf8]",
                0x14B: "cmp r12, 3", 0x14F: "jne 0x2a0c0af", 0x15F: "mov rax, qword ptr [rsp + 0x100]",
                0x167: "mov qword ptr [rsp + 0x10], rax", 0x16C: "movzx eax, byte ptr [rsp + 0x108]",
                0x178: "mov eax, dword ptr [rsp + 0x109]", 0x183: "mov eax, dword ptr [rsp + 0x10c]",
                0x201: 0x29E6C90, 0x206: "cmp r12d, 2", 0x20A: "jne 0x2a0c17b",
                0x20C: "mov r12d, 3", 0x217: "lea rsi, [rsp + 0x3a]", 0x21C: "mov rax, qword ptr [rsp + 0x10]",
                0x226: "mov r9b, 0x27", 0x229: "jmp 0x2a0c1ca", 0x296: "mov qword ptr [r14], r12",
                0x29D: "mov byte ptr [r14 + 0x10], r9b", 0x2B1: "mov qword ptr [r14 + 0x18], rax",
                0x2B5: "mov byte ptr [r14 + 0x20], cl", 0x2C1: "mov dword ptr [r14 + 0x21], eax",
                0x2C5: "mov dword ptr [r14 + 0x24], ecx"})
    t.lsda(a, 0x13E, 0x35E)
    t.lsda(a, 0x201, 0x34C)
    abstract = bytes(range(8))
    require(combine_bytes(abstract[:1], abstract[1:5], abstract[4:]) == abstract, "pointer reconstruction")
    # Second observer. [rsp+0x308, +0x318) -> +0x220 -> +0x137 -> +0x308.
    a = 0x2A26D40
    t.span(a, 0x53A, 0x68E)
    t.check(a, {0x53A: "lea rdi, [rsp + 0x300]", 0x54A: "mov r14, qword ptr [rsp + 0x300]",
                0x552: "cmp r14, 3", 0x556: "jne 0x2a272c0", 0x580: "movdqu xmm0, xmmword ptr [rsp + 0x308]",
                0x599: "movdqa xmmword ptr [rsp + 0x220], xmm0", 0x5C0: 0x29E6C90,
                0x5C5: "cmp r14d, 2", 0x5C9: "jne 0x2a273d3", 0x5CF: "movdqa xmm0, xmmword ptr [rsp + 0x220]",
                0x5E8: "movdqu xmmword ptr [rsp + 0x137], xmm0", 0x5F5: "mov bpl, 0x27",
                0x608: "movaps xmm0, xmmword ptr [rsp + 0x130]", 0x610: "movaps xmm1, xmmword ptr [rsp + 0x140]",
                0x618: "movups xmmword ptr [rsp + 0x311], xmm1", 0x620: "movups xmmword ptr [rsp + 0x301], xmm0",
                0x66A: "mov byte ptr [rsp + 0x300], bpl", 0x67A: "lea rsi, [rsp + 0x300]", 0x682: 0x1705060})
    t.lsda(a, 0x545, 0x13D6)
    t.lsda(a, 0x5C0, 0x138F)
    t.lsda(a, 0x682, 0x1383)
    source = list(range(0x308, 0x318))
    copied = {0x137+i: byte for i, byte in enumerate(source)}
    outgoing = {0x301+i: copied.get(0x130+i) for i in range(32)}
    require([outgoing[p] for p in source] == source, "variant 0x27 data offsets")
    # A 0x27 outer RPC error with inner 2 selects the -32603 arm, then the live release.
    a = 0x1705060
    t.span(a, 0, 0x30)
    t.span(a, 0x83, 0xFD)
    t.span(a, 0xFE, 0x116)
    t.reference(a, 0x22, "rax", 0x47E2FC)
    table = 0x47E2FC
    index = 0x27 - 0x24
    disp = t.x.b.read(".rodata", table+4*index, 4)
    t.literal(table+4*index, disp)
    require(table + struct.unpack("<i", disp)[0] == a+0x83, "RPC arm")
    t.check(a, {0xB: "mov rbx, rsi", 0x11: "lea rcx, [rax - 0x24]", 0x17: "cmp rax, 0x25",
                0x1B: "cmovae rdx, rcx", 0x30: "jmp rcx", 0x83: "cmp dword ptr [rbx + 8], 1",
                0x87: "mov eax, 0xffff82fb", 0x8C: "mov ebp, 0xffff80a5", 0x91: "cmove ebp, eax",
                0xA5: 0x174C930, 0xB8: "mov dword ptr [r14 + 0x30], eax",
                0xBC: "mov dword ptr [r14 + 0x34], ebp", 0xE2: "cmp byte ptr [rbx], 0x25",
                0xE5: "jb 0x170514f", 0xE7: "mov rdi, rbx", 0x101: "cmp byte ptr [rbx], 0x25",
                0x104: "jb 0x170516e", 0x106: "mov rdi, rbx", 0x116: 0x1680CAB})
    t.lsda(a, 0xA5, 0xFE)
    t.lsda(a, 0x109, 0x116, 1)
    a = 0x17041E0
    t.span(a, 5, 0x25)
    t.span(a, 0x55, 0x66)
    t.span(a, 0x89, 0x95)
    t.check(a, {8: "lea rdx, [rax - 0x24]", 0x12: "cmovae rcx, rdx", 0x19: "cmp edx, 2",
                0x1C: "jb 0x1704311", 0x25: "jne 0x1704235", 0x55: "mov rax, qword ptr [rdi + 8]",
                0x59: "cmp rax, 2", 0x63: "cmp eax, 2", 0x66: "je 0x1704269",
                0x89: "mov rdi, qword ptr [rdi + 0x10]", 0x8D: "mov rax, qword ptr [rdi]",
                0x95: "jmp qword ptr [rax]"})
    return dict(created_after_poll=dict(outer=2, inner=2, payload="0x6444bb8", drop="0x2a01a40"),
                first=dict(site="0x2a0c08e", outward=[3, 0x27, 2], offsets=[0, 16, 24, 32]),
                second=dict(site="0x2a27285", outgoing=[0x27, 2], offsets=[0, 8, 16],
                            rpc_index=index, code=0xFFFF80A5-2**32, inner_one=0xFFFF82FB-2**32,
                            release="0x1704275", normal="0x170514a", unwind="0x1705169"),
                alternate_odd=("0x6444be8", "0x2a01850"))


def rpc_message(t):
    a = 0x174C930
    t.span(a, 0xC, 0x30)
    t.span(a, 0x7B, 0x83)
    t.span(a, 0x1B4, 0x227)
    t.reference(a, 0x22, "rcx", 0x480500)
    t.reference(a, 0x1B4, "rcx", 0x480CD4, struct.pack("<III", 40001, 40003, 40004))
    t.reference(a, 0x1CD, "rax", 0x1688A20)
    t.reference(a, 0x1D9, "rsi", 0x449BD4, b"\x17Unexpected error (code=\xc0\x01)\0")
    t.check(a, {0xE: "movzx ecx, byte ptr [rsi]", 0x11: "lea rdx, [rcx - 0x24]",
                0x1B: "cmovae rax, rdx", 0x30: "jmp rdx", 0x7B: "mov rax, qword ptr [rsi + 8]",
                0x7F: "cmp rax, 1", 0x83: "ja 0x174cae4", 0x1BB: "mov eax, dword ptr [rcx + rax*4 - 8]",
                0x1EA: 0x141E3A0})
    t.check(0x1688A20, {9: "mov ecx, dword ptr [rdi]", 0xB: "mov edx, 0xa"})
    t.reference(0x1688A20, 0x10, "rax", 0x46EA12, b"".join(f"{n:02}".encode() for n in range(100)))
    index = 0x27 - 0x24
    t.literal(0x480500 + index*4, struct.pack("<i", a+0x7B-0x480500))
    return {str(tag): f"Unexpected error (code={int.from_bytes(t.x.b.read('.rodata', 0x480CD4 + (tag-2)*4, 4), 'little')})"
            for tag in (2, 3, 4)}


def quote_gate(t):
    t.check(0x14CCA10, {5: "mov rbx, rsp", 0xB: 0x5C8AFB0, 0x11: "mov rdi, rbx", 0x14: 0x14CBE80})
    t.check(0x14CC980, {5: "mov rbx, rdi", 0x12: 0x5C8AFB0, 0x36: "lea rsi, [rsp + 0x10]",
                        0x3B: "mov rdi, rbx", 0x3E: 0x14CC070, 0x51: 0x14C4D00})
    # Default shlex configuration, both first and subsequent items. 0x8000...0001 is the
    # quote error. The enclosing String Result translates that to signed MIN.
    a = 0x5C67050
    t.span(a, 0x3DB, 0x47C)
    t.check(a, {0xE: "test rcx, rcx", 0x11: "je 0x5c6742b", 0x17: "mov rbx, rcx",
                0x1A: "mov r15, rdx", 0x1D: "cmp byte ptr [rsi], 0", 0x20: "je 0x5c67464",
                0x414: "xor eax, eax", 0x420: "cmp rbx, rax", 0x423: "je 0x5c67076",
                0x429: "cmp byte ptr [r15 + rax], 0", 0x42E: "lea rax, [rax + 1]",
                0x432: "jne 0x5c67470", 0x434: "movabs rax, 0x8000000000000000",
                0x43E: "inc rax", 0x441: "mov qword ptr [rdi], rax"})
    t.reference(a, 0x3E8, "rax", 0x94725E, b"''")
    a = 0x1541040
    t.span(a, 0x6E, 0xC0)
    t.span(a, 0x147, 0x193)
    t.span(a, 0x1FF, 0x259)
    t.check(a, {0x2B: "mov rax, qword ptr [rsi + 0x18]", 0x2F: "mov qword ptr [rsp + 0x30], rax",
                0x82: 0x150CAF0, 0x9D: 0x5C67050, 0xA8: "movabs rax, 0x8000000000000001",
                0xB2: "cmp r15, rax", 0xB5: "je 0x154123f",
                0x155: 0x150CAF0, 0x170: 0x5C67050, 0x17B: "movabs rax, 0x8000000000000001",
                0x185: "cmp rbp, rax", 0x188: "je 0x1541272", 0x204: "mov byte ptr [rax], 1",
                0x237: "mov byte ptr [rax], 1"})
    a = 0x15B0450
    t.span(a, 0x11, 0x5A)
    t.span(a, 0xA5, 0xFB)
    t.span(a, 0x192, 0x1AB)
    t.check(a, {0x14: "movabs r12, 0x8000000000000000", 0x23: "mov byte ptr [rsp + 0xf], 0",
                0x3C: "lea rax, [rsp + 0xf]", 0x50: 0x1541040, 0x55: "cmp byte ptr [rsp + 0xf], 1",
                0x5A: "jne 0x15b04f5", 0xBA: "cmp r13, r12", 0xBD: "je 0x15b05f8",
                0xF6: 0x150D100, 0x197: "cmp rax, r12", 0x19A: "je 0x15b05f8",
                0x1A5: "mov r12, rax", 0x1A8: "mov qword ptr [rbx], r12"})
    # Empty collection and empty joined string both have capacity zero.
    t.check(0x150D100, {0xE: "test rdx, rdx", 0x11: "je 0x150d157", 0x57: "mov qword ptr [rdi], 0",
                        0x101: "movups xmmword ptr [rdi], xmm0"})
    # Linux path rejection on both sides of the inline-buffer threshold.
    t.check(0x1500A60, {0x1D: 0x5C9C810, 0x23: "cmp dword ptr [rsp + 0x10], 2",
                        0x78: "xor eax, eax", 0x92: 0x5C9C810, 0xC3: "cmp eax, 0x4000", 0xC8: "sete al"})
    a = 0x5C9C810
    t.span(a, 0x16, 0x6B)
    t.span(a, 0x7B, 0x123)
    t.check(a, {0x16: "cmp rdx, 0x17f", 0x1D: "ja 0x5c9ca14",
                0x36: "mov byte ptr [rbp + r14 - 0x250], 0",
                0x50: "cmp byte ptr [rbp + rdx - 0x250], 0", 0x58: "je 0x5c9c92a",
                0x11A: "cmp rdx, r14", 0x11D: "jne 0x5c9c9c8",
                0x1C3: "mov qword ptr [rbx], 2", 0x211: 0x5C78CD0})
    t.reference(a, 0x1B8, "rax", 0x64C2FB8)
    t.check(0x5C78CD0, {0x19: 0x141E960, 0x26: "neg rax", 0x29: "jno 0x5c78d25",
                        0x41: "call r15", 0x61: "mov qword ptr [r12], 2"})
    t.reference(0x5C78CD0, 0x55, "rax", 0x64C2FB8)
    msg = b"file name contained an unexpected NUL byte"
    require(t.x.word(0x64C2FC0) == len(msg), "path error length")
    t.literal(t.x.word(0x64C2FB8), msg)
    t.span(0x141E960, 0x100, 0x14F)
    # Copy and move require a valid source. Only the destination's parent need
    # have succeeded. A separate caller check is needed for the last component.
    a = 0x15028F0
    t.span(a, 0x11, 0x38)
    t.span(a, 0xA6, 0x171)
    t.check(a, {0x30: 0x1500A60, 0x38: "je 0x1502aeb", 0xC7: 0x1500A60, 0xE9: 0x5C8F4C0,
                0x14D: "mov byte ptr [rsp + 0x48], 0", 0x161: 0x15B0450,
                0x16E: "neg rax", 0x171: "jo 0x1502ad5", 0x1E5: 0x14CCA10})
    for off, reg, ptr, text in ((0xFD, "rcx", 0x465A07, b"-al"), (0x104, "rdx", 0x465A05, b"-R"),
                                 (0x115, "rcx", 0x465A0A, b"cp")):
        t.reference(a, off, reg, ptr, text)
    a = 0x1502DA0
    t.span(a, 0xE, 0xB9)
    t.reference(a, 0x67, "rax", 0x465A0C, b"mv")
    t.check(a, {0x2F: 0x5C9C810, 0x35: "cmp dword ptr [rsp + 0x30], 2",
                0x3A: "je 0x1502ebf", 0x95: "mov byte ptr [rsp + 7], 0",
                0xA9: 0x15B0450, 0xB6: "neg rax", 0xB9: "jo 0x1502f5a", 0x1BA: 0x14CCA10})
    a = 0x15024A0
    t.span(a, 0x113, 0x1AB)
    t.span(a, 0x1DE, 0x1E8)
    t.check(a, {0x11: "mov rbx, rcx", 0x14: "mov r14, rdx", 0xBD: 0x5CA5110,
                0x113: 0x5CAB560, 0x129: 0x5C8E8C0, 0x13C: 0x16815E0,
                0x163: 0x1500A60, 0x185: 0x5C8F4C0, 0x1A5: "mov rdx, r14",
                0x1A8: "mov rcx, rbx", 0x1AB: 0x1502DA0})



def destinations(t):
    # gate on normal success of is_dir or recursive create before the two owner use sites
    a = 0x44681E0
    t.span(a, 0x34, 0x109)
    t.span(a, 0x182, 0x21D)
    t.span(a, 0x23A, 0x28C)
    t.span(a, 0x2DA, 0x2FC)
    t.span(a, 0x502, 0x529)
    t.check(a, {0xCD: 0x1500A60, 0xD5: "jne 0x44682de", 0xEF: 0x5C8F4C0,
                0xF8: "jne 0x446897c", 0x18D: "mov rdx, rbx", 0x190: "mov rcx, r12",
                0x199: 0x15028F0, 0x1A2: "jne 0x446887c", 0x1DC: 0x141E3A0,
                0x21D: 0x141E3A0, 0x24A: "mov byte ptr [rsp + 0x48], 2", 0x28C: 0x141E3A0,
                0x2DA: "mov rdx, qword ptr [rsp + 0x68]", 0x2DF: "mov rcx, qword ptr [rsp + 0x70]",
                0x2FC: 0x15028F0, 0x514: "mov rdx, rbx", 0x517: "mov rcx, r12",
                0x520: 0x15028F0, 0x529: "jne 0x446887c"})
    t.reference(a, 0x48, "rax", 0x1696D50)
    t.reference(a, 0x1BC, "rax", 0x44DBED0)
    t.reference(0x44DBED0, 0x13, "rax", 0x1696D50)
    t.span(0x1696D50, 0, 0x11)
    t.reference(a, 0x1C8, "rsi", 0x434739, b"\xc0\x0b/checkpoint\0")
    t.reference(a, 0x1FD, "rax", 0x1689420)
    for off in (0x209, 0x27B):
        t.reference(a, off, "rsi", 0x43AA84, b"\xc0\x01/\xc0\0")
    t.reference(a, 0x26F, "rax", 0x1696DB0)
    t.span(0x1696DB0, 0, 0x48)
    t.reference(0x1696DB0, 0x39, "rsi", 0x459A58, b"EvmState")
    # The extra dispatch wrapper either passes the original RSI or restores it from R15.
    for a in (0x4E4A740, 0x4E46E40, 0x4E49960, 0x4E45A30):
        t.check(a, {0xF: "test edx, edx", 0x13: "mov r15, rsi", 0x64: "mov rsi, r15",
                    0x96: "mov rsi, r15", 0xF7: "mov rsi, r15"})
        t.span(a, 0x8E, 0x99)
    # Three caller frames hold the entire destination descriptor at argument+16.
    bad, checkpoint = b"/tmp/abci_state_bad_abci_digest.rmp", b"/tmp/abci_checkpoint.rmp"
    for a, off, ptr, path, stack, arg in (
        (0x5A04E40, 0x12E9, 0x93A5F8, bad, 0x10, 0x1306),
        (0x5A06600, 0x1379, 0x93A5F8, bad, 0x20, 0x1396),
        (0x5A6DD30, 0x164, 0x93AFA1, checkpoint, 0x50, 0x17E),
    ):
        t.reference(a, off, "rax", ptr, path)
        t.check(a, {off+7: f"mov qword ptr [rsp + {stack+16:#x}], rax",
                    off+12: f"mov qword ptr [rsp + {stack+24:#x}], {len(path):#x}",
                    arg: f"lea rsi, [rsp + {stack:#x}]"})
        t.span(a, off, arg)
    for mid, owner, writer in ((0x4E35990, 0x4E4A960, 0x50DD9D0), (0x4E35C10, 0x4E4AC70, 0x50DEB30)):
        t.check(mid, {0xC: "mov r14, rsi", 0x42: "movups xmm0, xmmword ptr [r14 + 0x10]",
                      0x4C: "movups xmmword ptr [rsp + 0x50], xmm0",
                      0xC9: "lea rdi, [rsp + 0x48]", 0x176: "lea rdi, [rsp + 0x48]"})
        t.check(owner, {0x12: "mov r14, qword ptr [rdi + 8]", 0x16: "mov r15, qword ptr [rdi + 0x10]",
                        0x47: "mov rsi, r14", 0x4A: "mov rdx, r15", 0x4D: writer})
        t.check(writer, {0x14: "mov r14, rdx", 0x17: "mov r15, rsi", 0x1F1: 0x15020F0,
                         0x202: "mov rdx, r15", 0x205: "mov rcx, r14", 0x20B: 0x15024A0})
    # First of two returned paths. The second path is a different status record.
    for root, mid, owner in ((0x5485A60, 0x4E35E90, 0x4E4AF80), (0x5485F80, 0x4E363C0, 0x4E4B3F0)):
        t.check(root, {0x2A: "mov rsi, qword ptr [rax + 0x28]", 0x36: "lea rdi, [rsp + 0x50]",
                       0x3B: 0x38D8240, 0x41: "mov rax, qword ptr [rsp + 0x60]",
                       0x46: "mov qword ptr [rsp + 0x30], rax", 0x4B: "movups xmm0, xmmword ptr [rsp + 0x50]",
                       0x50: "movaps xmmword ptr [rsp + 0x20], xmm0", 0xA9: "lea rbp, [rsp + 0x20]",
                       0xAE: "mov qword ptr [rsp + 0x120], rbp", 0xBB: "lea r14, [rsp + 0x110]",
                       0xC3: "mov rsi, r14"})
        t.check(mid, {0xE: "mov r14, rsi", 0x44: "mov rax, qword ptr [r14 + 0x10]",
                      0x4C: "mov r12, qword ptr [rax + 8]", 0x50: "mov r15, qword ptr [rax + 0x10]",
                      0xD7: "mov rdx, r12", 0xDA: "mov rcx, r15", 0x1A3: "mov rdx, r12", 0x1A6: "mov rcx, r15"})
        t.check(owner, {0x11: "mov rbx, rcx", 0x14: "mov r14, rdx", 0xDD: "mov rdx, r14",
                        0xE0: "mov rcx, rbx", 0xE3: 0x15024A0})
    a = 0x38D8240
    t.check(a, {0xE: "mov r15, rsi", 0x4A: "lea rdi, [rsp + 0x58]", 0x4F: "mov rsi, r15",
                0x52: 0x38D8100, 0x116: "mov rax, qword ptr [rsp + 0x68]",
                0x11B: "mov qword ptr [rbx + 0x10], rax", 0x11F: "movups xmm0, xmmword ptr [rsp + 0x58]",
                0x124: "movups xmmword ptr [rbx], xmm0", 0x12C: "movups xmmword ptr [rbx + 0x18], xmm0"})
    a = 0x38D8100
    t.span(a, 0xB, 0xBA)
    t.check(a, {0xE: "mov qword ptr [rsp + 0x50], rsi", 0x72: "call r12", 0xBA: "call r12"})
    t.reference(a, 0x3F, "rax", 0x646E9F0)
    require(t.x.word(0x646E9F8) == 20, "base subdirectory length")
    t.literal(t.x.word(0x646E9F0), b"periodic_abci_states")
    t.reference(a, 0x57, "rsi", 0x448B77, b"\xc0\x06/data/\xc0\0")
    t.reference(a, 0x5E, "r12", 0x141E3A0)
    t.reference(a, 0x89, "rax", 0x150CE90)
    t.reference(0x150CE90, 0x22, "rax", 0x465BC9, b"%Y%m%d")
    t.reference(a, 0x9F, "rax", 0x1689420)
    t.reference(a, 0xAB, "rsi", 0x432D1A, b"\xc0\x01/\xc0\x01/\xc0\x04.rmp\0")
    t.check(0x1689420, {9: "mov r8, qword ptr [rdi]", 0xC: "mov eax, 0x14"})
    t.reference(0x1689420, 0x11, "rdi", 0x46EA12, b"".join(f"{n:02}".encode() for n in range(100)))
    return dict(restore=["verified-home", "verified-home/checkpoint/<height>/EvmState"],
                literal=[bad.decode(), checkpoint.decode()],
                generated="<base>/data/periodic_abci_states/<date>/<height>.rmp")

