"""Producer checks for the three Bytes forms and rejection of non-value routes."""
from guards import error_only, numeric
from linked import ARRAY, BINARY, BYTES, EVEN, HEX, ODD, SPARE, STATIC, STRING, f, require
from methods import HEADER_VISITORS, visitors


def invariant(delta=-1):
    """Universal affine bounds checked at the vertices of len>=0, b>=0, len+b < UINT32_MAX."""
    u32 = (1 << 32) - 1
    # At the read, b = ebp, n = capacity = len+b+1. The three given
    # vertices bound all affine expressions below on the entire triangle.
    for length, b in ((0, 0), (u32-1, 0), (0, u32-1)):
        n = length + b + 1
        require(0 <= length < n <= u32 and 0 <= b <= u32-1, "append or range")
        require(length + 1 <= n and length + 1 < 1 << 64, "length overflow")
    # No carry for b==0. 1..u32-1 plus u32 does carry.
    require((delta & u32) == u32 and 1+(delta & u32) == 1 << 32, "carry threshold")
    for length in (0, u32-1):
        n = length+1
        require(length + 1 == n and 0 + (delta & u32) < 1 << 32, "bad termination")
    # Continuing domain is the other triangle with b>=1. Next state
    # preserves the same n. All inequalities here are affine, including carry.
    for length, b in ((0, 1), (u32-2, 1), (0, u32-1)):
        n = length+b+1
        total = b + (delta & u32)
        require(1 << 32 <= total < 2 << 32 and total - (1 << 32) == b-1 and
                length+1 + (b-1) + 1 == n, "bad loop step")
    return dict(min=1, max=u32, n="length + ebp + 1", append="length < n",
                exit="ebp == 0 before add, hence length + 1 == n")


def fixed_array(g):
    g.ops({0x11: "mov r12d, dword ptr [rsi + 8]", 0x15: "test r12, r12",
           0x21: "mov rdi, r12", 0x2A: "test rax, rax", 0x33: "mov qword ptr [rsp], r12",
           0x37: "mov qword ptr [rsp + 8], rax", 0x3C: "mov qword ptr [rsp + 0x10], 0",
           0x48: "lea ebp, [r12 - 1]", 0x50: "mov rax, qword ptr [rsp + 8]",
           0x55: "mov byte ptr [rax + r13], r12b", 0x59: "inc r13",
           0x5C: "mov qword ptr [rsp + 0x10], r13", 0x61: "add ebp, -1",
           0x6A: "mov dword ptr [r14 + 8], ebp", 0xFF: "cmp al, 9",
           0x107: "mov r13, qword ptr [rsp + 0x10]", 0x10C: "cmp r13, qword ptr [rsp]",
           0x124: "mov r15, qword ptr [rsp]", 0x128: "mov r14, qword ptr [rsp + 8]",
           0x12D: "cmp r13, r15", 0x136: "test r13, r13", 0x13B: "test r14b, 1",
           0x145: "mov qword ptr [rbx + 0x10], r14", 0x149: "or r14, 1",
           0x14D: "mov qword ptr [rbx + 0x18], r13", 0x151: "mov qword ptr [rbx + 0x20], r14",
           0x161: "mov qword ptr [rbx + 0x10], 1", 0x169: "xorps xmm0, xmm0",
           0x16C: "movups xmmword ptr [rbx + 0x18], xmm0", 0x1D1: "mov qword ptr [rbx], 1",
           0x224: "mov qword ptr [rbx + 0x10], r14", 0x228: "mov qword ptr [rbx + 0x18], r13",
           0x22C: "mov qword ptr [rbx + 0x20], r14", 0x23B: "mov qword ptr [rbx], 0"})
    for off, op, dst in ((0x18, "je", 0x161), (0x64, "jae", 0x124), (0x101, "jne", 0x190),
                         (0x110, "jne", 0x50), (0x130, "jne", 0x1F0), (0x139, "je", 0x161),
                         (0x13F, "jne", 0x224)):
        g.branch(off, op, dst)
    g.call(0x24, 0x6355830)
    g.call(0xEE, 0x14BAE70)
    g.call(0x119, 0x141E080)
    g.origins(0x33, "r12", 0x11)
    g.origins(0x37, "rax", 0x24)
    g.origins(0x6A, "rbp", 0x48, 0x61)
    g.origins(0x12D, "r13", 0x59)
    g.word(0x107, 0x10, 0x3C, 0x5C)
    g.word(0x10C, 0, 0x33)
    g.word(0x124, 0, 0x33)
    g.word(0x128, 8, 0x37)
    g.cut(0x50, 0x110)
    g.cut(0x124, 0x64)
    g.cut(0x23B, 0x237)
    g.exits(0x23B, 0x1D1)
    # Induction removes the reallocation edge and the unequal-capacity edge.
    invalid = {(0x110, 0x116), (0x130, 0x1F0)}
    require(not g.walk(exclude=invalid) & {0x119, 0x21B}, "spare array path")
    g.record("fixed-count array", invariant=invariant(), excluded=["0x119", "0x21b"])


def text(g, decoder):
    decoder.ops({0x11: "mov rbx, rdi", 0x14: "test r13b, 1", 0x23: "cmp byte ptr [r15], 0x30",
                 0x29: "cmp byte ptr [r15 + 1], 0x78", 0x34: "add r13, -2", 0x3B: "shr rdi, 1",
                 0x3E: "mov qword ptr [rsp], rdi", 0x53: "mov r12, rax",
                 0x5F: "movabs rax, 0x8000000000000000", 0x69: "mov qword ptr [rbx], rax",
                 0x71: "mov r12d, 1", 0x77: "movabs rbp, 0x8000000000000000",
                 0x14D: "mov qword ptr [rbx], rbp", 0x239: "mov qword ptr [rbx], rsi",
                 0x23C: "mov qword ptr [rbx + 8], r12", 0x240: "mov qword ptr [rbx + 0x10], rsi"})
    decoder.call(0x44, 0x6355830)
    decoder.origins(0x69, "rax", 0x5F)
    decoder.origins(0x14D, "rbp", 0x77)
    decoder.origins(0x239, "r12", 0x44, 0x71)
    for off in (0x69, 0x14D, 0x239):
        decoder.origins(off, "rbx", "rdi")
    decoder.exits(0x69, 0x14D, 0x240)
    decoder.cut(0x240, 0x239)
    g.call(0x1C, HEX)
    g.ops({0x17: "lea rdi, [rsp + 0x18]", 0x22: "mov r14, qword ptr [rsp + 0x18]",
           0x27: "mov rax, r14", 0x2A: "neg rax", 0x33: "mov r15, qword ptr [rsp + 0x20]",
           0x38: "mov r12, qword ptr [rsp + 0x28]", 0x3D: "cmp r12, r14",
           0x42: "test r14, r14", 0x47: "test r15b, 1", 0x4D: "mov qword ptr [rbx + 0x10], r15",
           0x51: "or r15, 1", 0x55: "mov qword ptr [rbx + 0x18], r14",
           0x59: "mov qword ptr [rbx + 0x20], r15", 0x9E: "mov qword ptr [rbx + 0x10], 1",
           0xA6: "xorps xmm0, xmm0", 0xA9: "movups xmmword ptr [rbx + 0x18], xmm0",
           0xB6: "mov qword ptr [rbx + 0x10], r15", 0xBA: "mov qword ptr [rbx + 0x18], r14",
           0xBE: "mov qword ptr [rbx + 0x20], r15", 0xCD: "xor eax, eax",
           0xCF: "mov qword ptr [rbx], rax", 0x167: "mov eax, 1"})
    g.branch(0x2D, "jo", 0xE4)
    g.branch(0x40, "jne", 0x66)
    g.branch(0x45, "je", 0x9E)
    g.branch(0x4B, "jne", 0xB6)
    g.origins(0xCF, "rax", 0xCD, 0x167)
    g.exits(0xCF)
    g.cut(0xCD, 0xC9)
    require(0x95 not in g.walk(exclude={(0x40, 0x66)}), "hex spare path")
    g.record("both success words from rsi", excluded=["0x95"])


def binary_bytes(g):
    g.ops({0xB: "test rdx, rdx", 0x10: "mov r14, rdx", 0x13: "mov r12, rsi", 0x16: "mov rdi, rdx",
           0x1F: "test rax, rax", 0x24: "mov r15, rax", 0x27: "mov rdi, rax",
           0x2A: "mov rsi, r12", 0x2D: "mov rdx, r14", 0x36: "test r15b, 1",
           0x3C: "mov rax, r15", 0x3F: "or rax, 1", 0x43: "mov qword ptr [rbx + 0x10], r15",
           0x47: "mov qword ptr [rbx + 0x18], r14", 0x4B: "mov qword ptr [rbx + 0x20], rax",
           0x58: "mov qword ptr [rbx + 0x10], 1", 0x60: "xorps xmm0, xmm0",
           0x63: "movups xmmword ptr [rbx + 0x18], xmm0", 0x70: "mov qword ptr [rbx + 0x10], r15",
           0x74: "mov qword ptr [rbx + 0x18], r14", 0x78: "mov qword ptr [rbx + 0x20], r15",
           0x87: "mov qword ptr [rbx], 0"})
    g.branch(0xE, "je", 0x58)
    g.branch(0x22, "je", 0x9D)
    g.branch(0x3A, "jne", 0x70)
    g.call(0x19, 0x6355830)
    g.call(0x30, "memcpy")
    g.origins(0x36, "r15", 0x19)
    g.origins(0x30, "rdx", "rdx")
    g.origins(0x30, "rsi", "rsi")
    g.cut(0x87, 0x83)
    g.exits(0x87)


def dispatch(graph):
    g = graph(BYTES)
    family = visitors(g.binary, BYTES, HEADER_VISITORS)
    binary_bytes(graph(BINARY))
    fixed_array(graph(ARRAY))
    text(graph(STRING), graph(HEX))
    numeric(graph(0x3435D00), graph, 1)
    error_only(graph(0x2656FC0), 1)
    error_only(graph(0x263FCE0), 1)
    g.call(0x128, 0x2656FC0)
    g.call(0x685, 0x263FCE0)
    g.call(0x537, 0x16815E0)
    g.branch(0x14E, "jne", 0x6C5)
    g.branch(0x1D9, "jne", 0x3D6)
    g.branch(0x3F3, "je", 0x613)
    g.branch(0x542, "jne", 0x598)
    g.branch(0x559, "je", 0x5F2)
    g.ops({0x11B: "lea rdi, [rsp + 0x78]", 0x12D: "mov eax, dword ptr [rsp + 0x78]",
           0x14B: "cmp eax, 1", 0x168: "mov qword ptr [r14], 1",
           0x19F: "mov dword ptr [rsp + 0xa8], ebx", 0x1A6: "lea rdi, [rsp + 0x78]",
           0x1AB: "lea rsi, [rsp + 0xa0]", 0x1B8: "mov eax, dword ptr [rsp + 0x78]",
           0x1BC: "movups xmm0, xmmword ptr [rsp + 0x80]", 0x1C4: "movaps xmmword ptr [rsp + 0x50], xmm0",
           0x1C9: "movups xmm0, xmmword ptr [rsp + 0x90]", 0x1D1: "movaps xmmword ptr [rsp + 0x60], xmm0",
           0x1D6: "cmp eax, 1", 0x1F3: "mov qword ptr [r15], 1",
           0x3D6: "movaps xmm0, xmmword ptr [rsp + 0x50]", 0x3DB: "movaps xmm1, xmmword ptr [rsp + 0x60]",
           0x3E0: "movaps xmmword ptr [rsp + 0x40], xmm1", 0x3E5: "movaps xmmword ptr [rsp + 0x30], xmm0",
           0x3EA: "mov eax, dword ptr [rsp + 0xa8]", 0x3F1: "test eax, eax",
           0x40A: "mov qword ptr [rsp + 8], 1", 0x53D: "cmp dword ptr [rsp + 8], 1",
           0x544: "lea rdi, [rsp + 0x78]", 0x554: "cmp byte ptr [rsp + 0x78], 0",
           0x582: "mov qword ptr [rbx], 1", 0x5DE: "mov qword ptr [rdi], 1",
           0x5F2: "movups xmm0, xmmword ptr [rsp + 0x80]", 0x5FA: "movups xmm1, xmmword ptr [rsp + 0x90]",
           0x602: "movups xmmword ptr [rbx + 0x18], xmm1", 0x606: "movups xmmword ptr [rbx + 8], xmm0",
           0x60A: "mov qword ptr [rbx], 0", 0x613: "movaps xmm0, xmmword ptr [rsp + 0x30]",
           0x618: "movaps xmm1, xmmword ptr [rsp + 0x40]", 0x61D: "movups xmmword ptr [rsp + 0x20], xmm1",
           0x622: "movups xmmword ptr [rsp + 0x10], xmm0", 0x627: "mov qword ptr [rsp + 8], 0",
           0x646: "mov rax, qword ptr [rsp + 0x28]", 0x64B: "mov qword ptr [r15 + 0x20], rax",
           0x64F: "movups xmm0, xmmword ptr [rsp + 8]", 0x654: "movups xmm1, xmmword ptr [rsp + 0x18]",
           0x659: "movups xmmword ptr [r15 + 0x10], xmm1", 0x65E: "movups xmmword ptr [r15], xmm0",
           0x675: "lea rdi, [rsp + 0x78]", 0x6AC: "movups xmm0, xmmword ptr [rsp + 0x78]",
           0x6BD: "movups xmmword ptr [rbx], xmm0"})
    for off, reg in ((0x168, "r14"), (0x1F3, "r15"), (0x582, "rbx"), (0x5DE, "rdi"),
                     (0x60A, "rbx"), (0x65E, "r15"), (0x6BD, "rbx"),
                     (0xA7, "rdi"), (0x339, "rdi"), (0x5A5, "rdi")):
        g.origins(off, reg, "rdi")
    external = {k: g.binary.dest(g.at(k)) for k in g.ordinary if g.at(k).mnemonic == "jmp"
                and g.at(k).address not in g.tables and not g.succ[g.at(k).address]}
    require(external == {0xA7: 0x3435D00, 0x339: BINARY}, "unclassified tail transfer")
    g.cut(0x60A, 0x54F)
    g.cut(0x627, 0x1B3)
    g.cut(0x65E, 0x40A, 0x627)
    g.cut(0x6BD, 0x685)
    g.exits(0x168, 0x1F3, 0x582, 0x5A5, 0x5DE, 0x60A, 0x65E, 0x6BD, exclude={(0x14E, 0x6C5)})
    require(not {0x707, 0x722} & g.walk(exclude={(0x14E, 0x6C5)}), "map diagnostic")
    return family


def table(length, ptr, capacity):
    require(0 <= length <= capacity and ptr > 0, "invalid vector")
    if length != capacity:
        return SPARE
    return STATIC if not length else ODD if ptr & 1 else EVEN
