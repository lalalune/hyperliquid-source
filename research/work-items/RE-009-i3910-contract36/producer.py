"""The three installer arguments, cached hashes, padding and replacement Arc."""
from witness import (
    ALLOC, BUILD, EVEN, INSTALL, LEGACY, ODD, READ, RELEASE, SETUP, UPDATE, check, const_pair,
    consumers, dispatch, exclude, flow, methods, require, sha, table_ref, via_rip,
)

from proof import Flow, cs, straight, verify_ops
from witness import EMPTY_HASH
from action_wire_usd_send_digest_115 import keccak256

OWN = 0x646e188
CONTRACTS = (
    (0x1f, 0x26, 0x30, 0x33, 0x64fd8f8, 544, 353, "fd053fae53aa5ff797c8de9d38f5180d3c280228ae2d669ef9a83ab7834dac83"),
    (0x35, 0x3c, 0x46, 0x22, 0x64fd918, 122, 61, "89c9f51d82a9ec4b4f386d157c477ac7e396bff125e461f691be57bc5d2f816a"),
    (0x4b, 0x52, 0x61, 0x55, 0x64fd938, 2041, 1194, "f7d3c155f5cbc8c04736f97f628e0547f2c7cd6d7bc38acfaf74d7e975f81d6b"),
)


def padding(data):
    """Linear static analysis of the length correction at 0x5bde030. No opcode execution."""
    n = len(data)
    require(0 < n < 1 << 61, "legacy input domain")
    offset = count = last = 0
    while offset < n:
        previous, last = last, data[offset]
        offset += last - 0x5e if 0x60 <= last <= 0x7f else 1
        count += 1
    # rax == 0 selects +203 (the previous opcode). Otherwise +137 uses the final opcode.
    extra = int(last != 0) + int(0xe6 <= (last or previous) <= 0xe8)
    return count, offset - n, offset - n + extra


def descriptors(b):
    g = flow(b, SETUP)
    check(b, SETUP, {0x19: "mov r15, rsi"}, calls=[(v[2], INSTALL) for v in CONTRACTS],
          blocks=[(0x19, 0x61)], regs=[(v[2], "rdi", 0, "rsi") for v in CONTRACTS])
    require(not any(t == 8 and 0x64fd8f8 <= v < 0x64fd958 for t, v in b.rela.values()),
            "indirect descriptor reference")
    table = methods.vtable(b, OWN)
    require(dispatch.static_table(b, OWN, table) == [hex(OWN), "0x3913e90", "0x3913e80"], "static receiver")
    rows = []
    for addr, desc, call, tag, pos, n, count, digest in CONTRACTS:
        location = via_rip(g.ins[SETUP + addr])
        require(location is not None, "address reference")
        table_ref(g, addr, "rsi", location)
        table_ref(g, desc, "rdx", pos)
        require(b.read(".rodata", location, 20) == bytes([tag]) * 20, "contract address")
        require(b.rela[pos] == (8, OWN) and b.rela[pos + 8][0] == 8, "descriptor pointers")
        data = b.rela[pos + 8][1]
        require(pos + 16 not in b.rela and pos + 24 not in b.rela and
                b.read(".data", pos + 16, 16) == n.to_bytes(8, "little") + bytes(8), "descriptor length or tag")
        blob = b.read(".rodata", data, n)
        require(sha(blob) == digest, "embedded code digest")
        require(padding(blob) == (count, 0, 1) and blob[-1] in (0x32, 0x33), "nonempty one-byte padding")
        digest_key = keccak256(bytes(blob))
        require(keccak256(b'') == EMPTY_HASH and digest_key not in (EMPTY_HASH, bytes(32)) and
                digest_key != keccak256(bytes(blob) + bytes(1)), 'nonempty prefix key')
        rows.append(dict(key=digest_key.hex(), address=f"{tag:02x}" * 20, at=hex(location), call=hex(SETUP + call),
                         descriptor=hex(pos), static=hex(OWN), code_at=hex(data), code_sha256=digest,
                         prefix=n, scan_count=count, truncated_push_bytes=0, pad=1, backing=n + 1))
    return rows


def keys(b):
    # The Once invocation uses +32 of the method table, not its adjacent +24 entry.
    table_ref(flow(b, 0x4350478), 0x2d, "rcx", 0x64875e8)
    require(b.rela[0x64875e8 + 32] == (8, 0x434fe30), "hash initialization callback")
    x = check(b, 0x4350478, {
        0: "mov eax, dword ptr [rdi + 0x20]", 5: "jne 0x4350480", 7: "ret ",
        0x11: "mov qword ptr [rax], rsi", 0x14: "mov qword ptr [rax + 8], rdi",
        0x18: "add rdi, 0x20", 0x25: "lea rdx, [rsp + 8]", 0x2a: "mov qword ptr [rdx], rax",
        0x3b: "push 1", 0x3d: "pop rsi"},
        calls=[(0x3e, 0x5c87d50)])
    g = Flow(b, 0x5c87d50)
    a = g.start
    live = methods.reachable_except(g, {(a + 0x24, a + 0x129)})
    require(all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in g.ins
                for i in g.code if i.address in live and i.group(cs.CS_GRP_JUMP)),
            "uncovered Once branch for esi=1")
    require(a + 0xf4 in live and [i.address - a for i in g.code if i.address in live and
            ("[rbp - 0x50]" in i.op_str or "[rbp - 0x48]" in i.op_str)] == [0x11, 0x15, 0xec, 0xf0],
            "Once loads and spills")
    straight(g, 0, 0x24)
    straight(g, 0xec, 0xf4)
    y = verify_ops(g, {
        0x22: "test esi, esi", 0x24: "je 0x5c87e79",
        0x11: "mov qword ptr [rbp - 0x50], rcx", 0x15: "mov qword ptr [rbp - 0x48], rdx",
        0xec: "mov rdi, qword ptr [rbp - 0x48]", 0xf0: "mov rax, qword ptr [rbp - 0x50]",
        0xf4: "call qword ptr [rax + 0x20]"})
    z = check(b, 0x434fe30, {
        0xe: "mov rcx, qword ptr [rdi]", 0x11: "mov rax, qword ptr [rcx]",
        0x14: "mov r12, qword ptr [rcx + 8]", 0x28: "mov rax, qword ptr [rax]",
        0x2b: "mov rdx, qword ptr [rax + 0x40]", 0x2f: "mov rbx, qword ptr [rax + 0x50]",
        0x33: "cmp rbx, rdx", 0x36: "ja 0x434ffce", 0x3c: "mov r14, qword ptr [rax + 0x38]",
        0xaf: "mov ecx, 0x88", 0xb4: "mov rsi, r14", 0xb7: "mov rdx, rbx",
        0x139: "mov byte ptr [rsp + r15 + 0xf0], 1", 0x142: "or byte ptr [rsp + 0x177], 0x80",
        0x14f: "mov edx, 0x88", 0x154: "mov ecx, 0x88", 0x168: "mov edx, 0x20",
        0x16d: "mov ecx, 0x88", 0x184: "movups xmmword ptr [r12 + 0x10], xmm1",
        0x18a: "movups xmmword ptr [r12], xmm0"},
        calls=[(0xba, 0x633a380), (0x15f, 0x633a380), (0x175, 0x633a460)],
        cuts={(0x36, 0x3c): [0x175]}, blocks=[(0x139, 0x18a)])
    t = check(b, 0x467ed80, {
        0x11: "mov r14, qword ptr [rsi + 8]", 0x15: "mov r12, qword ptr [rsi + 0x10]",
        0x7f: "mov ecx, 0x88", 0x84: "mov rsi, r14", 0x87: "mov rdx, r12",
        0x109: "mov byte ptr [rsp + r15 + 0xd0], 1", 0x112: "or byte ptr [rsp + 0x157], 0x80",
        0x11d: "mov edx, 0x88", 0x122: "mov ecx, 0x88", 0x133: "mov edx, 0x20",
        0x138: "mov ecx, 0x88", 0x140: "mov rsi, rbx"},
        calls=[(0x8a, 0x633a380), (0x12d, 0x633a380), (0x143, 0x633a460)],
        regs=[(0x143, "rsi", 0, "rdi")], blocks=[(0x109, 0x143)])
    return dict(once=x, call=y, prefix=z, descriptor=t)


def installer(b):
    row = check(b, INSTALL, {
        0x18: "lea rdi, [rsp + 0xe0]", 0x162: "lea rsi, [rbx + 0x928]",
        0x169: "movdqu xmm0, xmmword ptr [rsp + 0xe0]", 0x172: "movdqu xmm1, xmmword ptr [rsp + 0xf0]",
        0x17b: "movdqa xmmword ptr [rsp + 0x60], xmm1", 0x181: "movdqa xmmword ptr [rsp + 0x50], xmm0",
        0x18a: "lea rdx, [rsp + 0x50]", 0x198: "cmp rax, 5", 0x19c: "jne 0x434d4a7",
        0x19e: "mov r12, qword ptr [rsp + 8]", 0x1a3: "test r12, r12", 0x1a6: "je 0x434d525",
        0x1b0: "mov rax, qword ptr [r12 + 0x40]", 0x1b5: "mov rdx, qword ptr [r12 + 0x50]",
        0x1ba: "cmp rdx, rax", 0x1bd: "ja 0x434d8b8", 0x1c3: "cmp rdx, qword ptr [r15 + 0x10]",
        0x1c7: "jne 0x434d4cd", 0x1c9: "mov rdi, qword ptr [r12 + 0x38]",
        0x1ce: "mov rsi, qword ptr [r15 + 8]", 0x1d8: "test eax, eax", 0x1da: "sete bpl",
        0x1de: "lock dec qword ptr [r12]", 0x20d: "xor ebp, ebp", 0x20f: "lock dec qword ptr [r12]",
        0x21f: "movdqu xmm0, xmmword ptr [rsp + 0xf0]", 0x228: "pcmpeqb xmm0, xmmword ptr [rsp + 0xc0]",
        0x231: "movdqu xmm1, xmmword ptr [rsp + 0xe0]", 0x23a: "pcmpeqb xmm1, xmmword ptr [rsp + 0xb0]",
        0x243: "pand xmm1, xmm0", 0x247: "pmovmskb eax, xmm1", 0x24b: "cmp eax, 0xffff",
        0x250: "sete al", 0x253: "test bpl, al", 0x256: "je 0x434d525", 0x258: "jmp 0x434d890",
        0x265: "lea rsi, [r15 + 0x18]", 0x269: "mov rax, qword ptr [r15]",
        0x26c: "mov rdx, qword ptr [r15 + 8]", 0x270: "mov rcx, qword ptr [r15 + 0x10]",
        0x27a: "call qword ptr [rax]", 0x284: "mov qword ptr [rsp + 0x50], rax",
        0x289: "mov ecx, dword ptr [rax + 0x78]", 0x28c: "add rax, 0x58",
        0x292: "jne 0x434d8a0", 0x298: "movdqu xmm0, xmmword ptr [rax]",
        0x29c: "movdqu xmm1, xmmword ptr [rax + 0x10]",
        0x2a1: "movdqa xmmword ptr [rsp + 0xc0], xmm1", 0x2aa: "movdqa xmmword ptr [rsp + 0xb0], xmm0",
        0x2b3: "mov r15, qword ptr [rsp + 0x50]", 0x2b8: "lock inc qword ptr [r15]",
        0x2bc: "jle 0x434d8cd", 0x2c2: "lea rdi, [rbx + 0x908]", 0x2c9: "mov qword ptr [rsp], r15",
        0x2cd: "lea rsi, [rsp + 0xe0]", 0x2dd: "lock dec qword ptr [r15]",
        0x37e: "je 0x434d70d", 0x384: "lea rdx, [rsp + 0x90]", 0x5e0: "lea rsi, [rsp + 0x50]", 0x5f3: "jmp 0x434d558"},
        calls=[(0x23, 0x467ed80), (0x4a, 0x3d48970), (0x18f, READ), (0x1d2, "bcmp"),
               (0x219, RELEASE), (0x27f, BUILD), (0x2d8, UPDATE), (0x2e6, RELEASE),
               (0x392, 0x3c28d80), (0x5eb, 0x4350478)],
        regs=[(0x23, "rsi", 0, "rdx"), (0x269, "r15", 0, "rdx"), (0x1c3, "r15", 0, "rdx"),
              (0x27a, "rdi", 8, "rsp"), (0x27f, "rdi", 8, "rsp"), (0x284, "rax", 0x27f, "rax"),
              (0x2c9, "r15", 0x2b3, "r15"), (0x2d8, "rdx", 8, "rsp"), (0x2d8, "rsi", 0x2cd, "rsi"),
              (0x392, "rdx", 0x384, "rdx"), (0x392, "rsi", 0, "rsi")],
        spills=[(0x2b3, 0x50, 0x284), (0x2d8, 0, 0x2c9), (0x392, 0xb0, 0x2aa), (0x392, 0xc0, 0x2a1)],
        cuts={(0x1c7, 0x1c9): [0x1d2], (0x27f, 0x284): [0x2d8], (0x2d8, 0x2dd): [0x392]},
        blocks=[(0x1b0, 0x1da), (0x21f, 0x258), (0x265, 0x292), (0x298, 0x2dd)])
    row["early_return"] = exclude(b, INSTALL, 0x256, 0x258, (0x2d8, 0x392))
    row["empty_digest"] = const_pair(b, INSTALL, 0x356, 0x35e)
    return row


def builder(b):
    row = check(b, BUILD, {
        0xd: "mov r14, qword ptr [rdi + 0x10]", 0x11: "test r14, r14", 0x14: "je 0x4325de1",
        0x1a: "movups xmm0, xmmword ptr [rbx]", 0x1d: "movups xmm1, xmmword ptr [rbx + 0x10]",
        0x21: "movaps xmmword ptr [rsp + 0x90], xmm1", 0x29: "movaps xmmword ptr [rsp + 0x80], xmm0",
        0x31: "mov rdi, rsp", 0x34: "lea rsi, [rsp + 0x80]",
        0x4b: "movups xmm2, xmmword ptr [rsp + 0x20]", 0x50: "movups xmm3, xmmword ptr [rsp + 0x30]",
        0x75: "mov qword ptr [rsp], 1", 0x7d: "mov qword ptr [rsp + 8], 1",
        0x90: "movups xmmword ptr [rsp + 0x30], xmm2", 0x95: "movups xmmword ptr [rsp + 0x40], xmm3",
        0x9a: "mov qword ptr [rsp + 0x50], r14", 0x9f: "mov dword ptr [rsp + 0x78], 3",
        0xac: "mov edi, 0x80", 0xb7: "test rax, rax", 0xba: "je 0x4325e1c",
        0xc0: "movups xmm0, xmmword ptr [rsp + 0x70]", 0xc5: "movups xmmword ptr [rax + 0x70], xmm0",
        0xd2: "movups xmm0, xmmword ptr [rsp + 0x50]", 0xd7: "movups xmmword ptr [rax + 0x50], xmm0",
        0xdb: "movups xmm0, xmmword ptr [rsp + 0x40]", 0xe0: "movups xmmword ptr [rax + 0x40], xmm0",
        0xf2: "movups xmm3, xmmword ptr [rsp + 0x30]", 0xf7: "movups xmmword ptr [rax + 0x30], xmm3",
        0x103: "movups xmmword ptr [rax], xmm0", 0x110: "ret "},
        calls=[(0x3c, LEGACY), (0xb1, ALLOC)], cuts={(0x14, 0x1a): [0x3c, 0xb1, 0x110]},
        regs=[(0x1a, "rbx", 0, "rdi"), (0x9a, "r14", 0xd, "r14"), (0x110, "rax", 0xb1, "rax")],
        spills=[(0xd2, 0x50, 0x9a)], blocks=[(0xd, 0xba), (0xc0, 0x110)])
    row["empty"] = exclude(b, BUILD, 0x14, 0x111, (0x3c, 0xb1, 0x110))
    return row


def analysis(b):
    consumers.legacy(b)
    row = check(b, LEGACY, {
        0x11: "mov rbx, qword ptr [rsi + 0x10]", 0x1d: "shr rax, 0x3d",
        0x8d: "mov r13, qword ptr [r13 + 8]", 0x91: "mov rdx, qword ptr [rax + 0x10]",
        0x9e: "add rdx, r13", 0xa1: "xor eax, eax", 0xa3: "mov rsi, r13", 0xa6: "jmp 0x5bde0f7",
        0xb0: "lea rcx, [rsi + 1]", 0xb4: "cmp al, 0x60", 0xb6: "lea rsi, [rsi + rax - 0x5e]",
        0xbb: "cmovl rsi, rcx", 0xbf: "mov rcx, rsi", 0xc2: "sub rcx, rdx", 0xc5: "jae 0x5bde159",
        0xc7: "mov edi, eax", 0xc9: "movzx eax, byte ptr [rsi]", 0xcc: "cmp rax, 0x5b",
        0xd0: "jne 0x5bde0e0", 0xec: "inc rsi", 0xef: "mov rcx, rsi", 0xf2: "sub rcx, rdx",
        0xf5: "jb 0x5bde0f7", 0xf7: "jmp 0x5bde162", 0x129: "test rax, rax", 0x12c: "je 0x5bde233",
        0x137: "add al, 0x1a", 0x139: "xor ebp, ebp", 0x13b: "cmp al, 3", 0x13d: "adc rbp, 1",
        0x141: "add rbp, rcx", 0x14a: "test rbp, rbp", 0x14d: "je 0x5bde1a4",
        0x14f: "mov rdx, qword ptr [r13 + 0x10]", 0x153: "mov r14, rdx", 0x156: "add r14, rbp",
        0x15f: "test r14, r14", 0x162: "jns 0x5bde211", 0x1e1: "je 0x5bde259",
        0x1f5: "mov r13, rax", 0x1fd: "mov rdx, qword ptr [rax + 0x10]", 0x201: "jmp 0x5bde264",
        0x203: "add dil, 0x1a", 0x207: "cmp dil, 3", 0x20b: "adc rcx, 0", 0x20f: "mov rbp, rcx",
        0x217: "jae 0x5bde17a", 0x234: "mov qword ptr [rsp + 0x10], r14",
        0x239: "mov qword ptr [rsp + 0x18], r13", 0x247: "mov rax, qword ptr [rax + 8]",
        0x24b: "mov qword ptr [rsp + 0x50], rax", 0x250: "cmp rdx, r14", 0x253: "ja 0x5bde416",
        0x259: "xor esi, esi", 0x25b: "test rdx, rdx", 0x25e: "je 0x5bde2af",
        0x260: "mov qword ptr [rsp + 0x48], rsi", 0x265: "lea rdi, [rsi + r13]",
        0x269: "mov rsi, qword ptr [rsp + 0x50]", 0x26e: "mov r14, rdx", 0x277: "mov rdx, r14",
        0x27a: "mov rsi, qword ptr [rsp + 0x48]", 0x27f: "add rsi, rdx", 0x287: "mov r14, rsi",
        0x28a: "add r14, rbp", 0x293: "mov rax, qword ptr [rsp + 0x10]",
        0x298: "cmp r14, rsi", 0x29b: "jbe 0x5bde312", 0x29d: "sub rax, rsi",
        0x2a0: "cmp rbp, rax", 0x2a3: "ja 0x5bde442", 0x2a9: "lea rdi, [rsi + r13]",
        0x2ad: "cmp rbp, 1", 0x2b1: "je 0x5bde2ff", 0x2cf: "mov byte ptr [rdi], 0",
        0x2d2: "inc rsi", 0x2d5: "mov rax, qword ptr [rsp + 0x10]",
        0x2da: "mov r13, qword ptr [rsp + 0x18]", 0x2df: "mov r14, rsi",
        0x2e7: "cmp r14, rax", 0x2ea: "jne 0x5bde337", 0x2ec: "test rax, rax", 0x2ef: "je 0x5bde366",
        0x2f1: "test r13b, 1", 0x2f5: "jne 0x5bde377", 0x2fa: "or rax, 1", 0x34e: "mov rax, r13"},
        calls=[(0x1e6, ALLOC), (0x271, "memcpy")], regs=[(0x1e6, "rdi", 0x156, "r14")],
        spills=[(0x2d5, 0x10, 0x234), (0x2da, 0x18, 0x239)],
        blocks=[(0xb0, 0xc5), (0xc7, 0xd0), (0x132, 0x141), (0x260, 0x27a), (0x2cf, 0x2df)])
    g = flow(b, LEGACY)
    row["allocation"] = [table_ref(g, off, "rcx", addr) for off, addr in ((0x2fe, EVEN), (0x347, ODD))]
    return row


def wrapped(b):
    slots = (0x446, 0x518, 0x5a8)
    row = check(b, INSTALL, {
        0x397: "movdqu xmm0, xmmword ptr [r14]", 0x39c: "movd xmm1, dword ptr [r14 + 0x10]",
        0x3a2: "pcmpeqb xmm1, xmmword ptr [rip - 0x3efb17a]",
        0x3aa: "pcmpeqb xmm0, xmmword ptr [rip - 0x3efc952]", 0x3b2: "pand xmm0, xmm1",
        0x3b6: "pmovmskb eax, xmm0", 0x3ba: "cmp eax, 0xffff", 0x3bf: "jne 0x434d87a",
        0x3c5: "add rbx, 0x1210", 0x3d3: "movaps xmmword ptr [rsp + 0x80], xmm0",
        0x3e2: "movaps xmmword ptr [rsp + 0x70], xmm0", 0x3f8: "xorps xmm0, xmm0",
        0x3fb: "movaps xmmword ptr [rsp], xmm0", 0x3ff: "movaps xmmword ptr [rsp + 0x10], xmm0",
        0x414: "pcmpeqb xmm0, xmm1", 0x428: "pcmpeqb xmm1, xmm2", 0x42c: "pand xmm1, xmm0",
        0x430: "pmovmskb eax, xmm1", 0x434: "cmp eax, 0xffff", 0x439: "je 0x434d743",
        0x43e: "lea rdx, [rsp + 0x70]", 0x49a: "movaps xmmword ptr [rsp + 0x70], xmm0",
        0x4a6: "movaps xmmword ptr [rsp + 0x80], xmm0", 0x4be: "mov qword ptr [rsp], 1",
        0x4e6: "pcmpeqb xmm0, xmm1", 0x4fa: "pcmpeqb xmm1, xmm2", 0x4fe: "pand xmm1, xmm0",
        0x502: "pmovmskb eax, xmm1", 0x506: "cmp eax, 0xffff", 0x50b: "je 0x434d7df",
        0x510: "lea rdx, [rsp + 0x70]", 0x52a: "mov qword ptr [rsp + 0x70], 0x12",
        0x533: "pxor xmm0, xmm0", 0x537: "movdqu xmmword ptr [rsp + 0x78], xmm0",
        0x53d: "mov qword ptr [rsp + 0x88], 0", 0x559: "mov qword ptr [rsp], 2",
        0x56f: "pcmpeqb xmm1, xmmword ptr [rsp + 0x80]", 0x580: "pcmpeqb xmm0, xmmword ptr [rsp + 0x70]",
        0x58e: "pand xmm0, xmm1", 0x592: "pmovmskb eax, xmm0", 0x596: "cmp eax, 0xffff",
        0x59b: "je 0x434d86f", 0x5a0: "lea rdx, [rsp + 0x70]", 0x5df: "ret "},
        calls=[(j, 0x3c287d0) for j in slots],
        cuts={(0x3bf, 0x3c5): slots, (0x2d8, 0x2dd): slots},
        regs=[(0x397, "r14", 0, "rsi"), (0x3c5, "rbx", 0, "rdi")] +
             [(j, "rdi", 0x3c5, "rbx") for j in slots] + [(j, "rsi", 8, "rsp") for j in slots] +
             [(j, "rdx", j - 8, "rdx") for j in slots],
        blocks=[(0x397, 0x446), (0x48e, 0x518), (0x52a, 0x5a8), (0x5d0, 0x5df)])
    g = flow(b, INSTALL)

    require(g.pred[INSTALL + 0x397] == {INSTALL + 0x392, INSTALL + 0x47e}, "account outcomes")

    def literal(off, n=16):
        return b.read(".rodata", via_rip(g.ins[INSTALL + off]), n)

    require(literal(0x3aa) == bytes([0x55]) * 16 and literal(0x3a2) == b"\x55" * 4 + bytes(12), "WHYPE")
    name = (literal(0x3db) + literal(0x3cc))[::-1]
    symbol = (literal(0x493) + literal(0x49f))[::-1]
    require(name == b"Wrapped HYPE" + bytes(19) + b"\x18" and symbol == b"WHYPE" + bytes(26) + b"\x0a",
            "packed name and symbol")
    for off in (0x40c, 0x420, 0x4de, 0x4f2, 0x567, 0x578):
        require(literal(off) == bytes(16), "zero comparison")
    require(literal(0x404) == literal(0x3cc) and literal(0x418, 4) == literal(0x3db, 4) and
            literal(0x4d6) == literal(0x49f) and literal(0x4ea, 4) == literal(0x493, 4), "nonzero slots")
    row["already_installed"] = exclude(b, INSTALL, 0x256, 0x258, slots)
    row["other_address"] = exclude(b, INSTALL, 0x3bf, 0x5ba, slots)
    return row
