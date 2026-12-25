"""Census boundaries and a spare-capacity counterexample in a second input format."""
from bisect import bisect_right
import re
import struct

from bindings import direct_users
from guards import error_only
from linked import (ADMIT, ARRAY, BINARY, BLOCK, BYTES, ENUM, HEADER, READER, SEALED, SPARE,
                    STRING, f, mask, normalize, require, sha, via_rip)
from methods import VISITORS, visitors
from visitors import table


def rip_uses(binary, slots):
    """RIP+disp32 ending at the instruction boundary, in FDE-covered .text."""
    image = binary.image
    sec = image.secs[".text"]
    data = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    starts = sorted(image.fdes)
    refs = {s: [] for s in slots}
    for m in re.finditer(br"(?=([\x05\x0d\x15\x1d\x25\x2d\x35\x3d]))", data):
        k = m.end(1)
        if k+4 > len(data):
            continue
        pos = sec["address"] + k
        dest = pos + 4 + struct.unpack_from("<i", data, k)[0]
        if dest not in slots:
            continue
        j = bisect_right(starts, pos)-1
        if j < 0 or image.fdes[starts[j]]["end"] < pos+4:
            continue
        a = starts[j]
        for i in binary.decode(a):
            if f.end(i) < pos+4:
                continue
            if f.end(i) == pos+4 and via_rip(i) == dest:
                refs[dest].append((a, i.address-a, i.mnemonic))
            break
    return refs


def census(graph):
    b = graph(READER).binary
    observed = direct_users(b, {READER, ADMIT, 0x176CC20})
    require(observed[READER] == [(0x26985D0, 0x48, "call")] and
            observed[ADMIT] == [(0x64E25A8, 0, "slot")] and
            observed[0x176CC20] == [(0x64E22D8, 0, "slot")], "caller origins changed")
    refs = rip_uses(b, [0x64E25A8, 0x64E22D8])
    require(refs[0x64E22D8] == [(ADMIT, 0x15, "call")], "converter caller")
    g = graph(0x26985D0)
    g.ops({0x2B: "mov byte ptr [rsp + 0x44], 0", 0x30: "mov byte ptr [rsp + 0x40], 1",
           0x35: "mov word ptr [rsp + 0x42], 0x20", 0x41: "lea rsi, [rsp + 0x20]"})
    g.call(0x48, READER)
    rows = [(READER, 0x4CE, ENUM, "reader-sequence"), (READER, 0xC75, ENUM, "reader-map"),
            (0x22EB590, 0x2B7, 0x1E8B2F0, "json-one"), (0x4212D60, 0x2AE, 0x4070C00, "json-two"),
            (0x3B6B4E0, 0x96, 0x43F9100, "scalar-excluded")]
    for seed, first, second in ((ENUM, 0x17BBCF0, 0x22EB9A0), (0x2F35020, 0x2F3ED50, 0x4212C50),
                                (0x478F2B0, 0x4792E90, 0x5AF82C0)):
        for a, off, use, base, check, branch, land in (
                (first, 0xAB, 0xE9, 0x768, 0xB0, 0xB8, 0xDC),
                (second, 0x2C, 0x73, 0x3F8, 0x31, 0x39, 0x66)):
            g = graph(a)
            g.call(off, seed)
            g.call(use, ADMIT)
            g.ops({check: f"cmp dword ptr [rsp + {base:#x}], 2"})
            g.branch(branch, "jne", land)
            require(g._origin(a+off, "rdi") == g._origin(a+use, "rsi") == {base}, "same input buffer")
            g.cut(use, off)
            g.stable(off, use, base+0x40, 32)
            rows.append((a, use, seed, "same-enum" if seed == ENUM else "different-enum"))
    s = graph(0x3B6B4E0)
    s.call(0x55, 0x43F9100)
    error_only(graph(0x43F9100), 2)
    s.ops({0x4B: "lea rdi, [rsp + 0x768]", 0x5A: "cmp dword ptr [rsp + 0x768], 2",
           0x8E: "lea rsi, [rsp + 0x768]"})
    s.branch(0x62, "jne", 0x89)
    s.call(0x96, ADMIT)
    s.cut(0x96, exclude={(0x62, 0x89)})
    require(sorted((a, off, "call") for a, off, _, _ in rows) == refs[0x64E25A8], "admission GOT users")
    return [[hex(a), hex(k), hex(a+k), hex(seed), context] for a, k, seed, context in sorted(rows)]


def siblings(b):
    """Shape corroboration and actual calls, without transferring the whole proof by similarity."""
    mirrors = {ENUM: 0x478F2B0, BLOCK: 0x489D540, SEALED: 0x4B1BA10, HEADER: 0x4A1BC70,
               BYTES: 0x4892330, BINARY: 0x4E30790, ARRAY: 0x4E30B20, STRING: 0x4E30DE0}
    shapes = []
    for a, c in mirrors.items():
        n = b.image.fdes[a]["end"] - a
        fields = mask(b.decode(c), c, n)
        require(b.image.fdes[c]["end"]-c == n and mask(b.decode(a), a, n) == fields and
                normalize(b.image.body(a, n), fields) == normalize(b.image.body(c, n), fields),
                "different sibling code")
        shapes.append([hex(a), hex(c), n, len(fields), sha(b.image.body(c, n))])
    edges = {}
    for a, dest, uses in (
            (0x478F2B0, 0x489D540, [0x110]), (0x489D540, 0x4B1BA10, [0x70B, 0xA53]),
            (0x4B1BA10, 0x4A1BC70, [0x2AC, 0xC3A]), (0x4A1BC70, 0x4892330, [0x1138, 0x2E5E]),
            (0x2F35020, 0x30E6FF0, [0x264]), (0x30E6FF0, 0x32718D0, [0x70B, 0xA53]),
            (0x32718D0, 0x32D5210, [0x2AC, 0xC3A]), (0x32D5210, 0x31A0A10, [0x113A]),
            (0x32D5210, 0x3044C60, [0x2E58]), (0x3044C60, 0x31A0A10, [0x21])):
        got = [i.address-a for i in b.decode(a) if i.mnemonic == "call" and b.dest(i) == dest]
        require(got == uses, "additional MessagePack edges")
        edges.setdefault(hex(a), {})[hex(dest)] = [hex(k) for k in uses]
    alt = visitors(b, 0x4892330, {0x4E30790: (0x83, [0x339, 0x54F]), 0x4E30B20: (0x237, [0x1B3]),
                                0x4E30DE0: (0xC9, [0x5A5])})
    other = visitors(b, 0x31A0A10, VISITORS)
    return dict(shapes=shapes, edges=edges, first=alt, second=other)


def spare(graph):
    """Represent one accepted element followed by end of sequence, with successful allocation."""
    grow = graph(0x141E080)
    grow.ops({0xB: "mov rbx, rdi", 0xE: "mov rsi, qword ptr [rdi]", 0x11: "lea rax, [rsi + rsi]",
              0x15: "cmp rax, 9", 0x19: "mov r14d, 8", 0x1F: "cmovae r14, rax",
              0x3D: "mov qword ptr [rbx + 8], rax", 0x41: "mov qword ptr [rbx], r14"})
    grow.call(0x2E, 0x141E0E0)
    grow.exits(0x41)
    # First JSON decoder. Array position 0 reads '[' and bypasses the string decoder.
    j = graph(0x1DF0D80)
    require(j.tables[j.start+0x102]["entries"][ord("[")-0x5B] == j.start+0x105, "array switch")
    j.ops({0x84: "lea r8d, [rdi - 0x5b]", 0x136: "lea rdi, [rsp + 0x60]", 0x13E: "mov edx, 1",
           0x19D: "mov rcx, qword ptr [rsp + 0x10]", 0x1A2: "test rcx, rcx", 0x1AB: "test rax, rax",
           0x2B9: "movups xmm0, xmmword ptr [rsp + 0x60]", 0x2BE: "movups xmm1, xmmword ptr [rsp + 0x70]",
           0x2C3: "movaps xmmword ptr [rsp + 0x50], xmm1", 0x2C8: "movaps xmmword ptr [rsp + 0x40], xmm0",
           0x5D9: "cmp qword ptr [rsp + 0x40], 0", 0x5E5: "movaps xmm0, xmmword ptr [rsp + 0x40]",
           0x5EA: "movaps xmm1, xmmword ptr [rsp + 0x50]", 0x5EF: "movups xmmword ptr [rbx + 0x10], xmm1",
           0x5F3: "movups xmmword ptr [rbx], xmm0"})
    j.call(0x143, 0x26918D0)
    j.call(0x17F, 0x1D77CF0)
    j.branch(0x1AE, "je", 0x2B9)
    j.origins(0x5F3, "rbx", "rdi")
    j.stable(0x143, 0x2B9, 0x60, 32)
    j.stable(0x2C8, 0x5E5, 0x40, 32)
    g = graph(0x26918D0)
    g.ops({0xE: "mov qword ptr [rsp + 0x30], rdi", 0x1C: "mov qword ptr [rsp + 8], 0",
           0x2E: "xor ebp, ebp", 0x3A: "lea r12, [rsp + 8]", 0x55: "mov byte ptr [rax + rbp], bl",
           0x58: "inc rbp", 0x5B: "mov qword ptr [rsp + 0x18], rbp", 0x6B: "cmp byte ptr [rsp + 0x20], 1",
           0x72: "cmp byte ptr [rsp + 0x21], 1", 0x86: "cmp byte ptr [rsp + 0x20], 1",
           0x92: "mov rbp, qword ptr [rsp + 0x18]", 0x97: "cmp rbp, qword ptr [rsp + 8]",
           0x9E: "mov rdi, r12", 0xA1: "call r13", 0xDB: "mov r15, qword ptr [rsp + 8]",
           0xE0: "mov r14, qword ptr [rsp + 0x10]", 0xE5: "mov r12, qword ptr [rsp + 0x18]",
           0xEA: "cmp r12, r15", 0xED: "mov rbx, qword ptr [rsp + 0x30]", 0x118: "mov edi, 0x18",
           0x128: "mov qword ptr [rax], r14", 0x12B: "mov qword ptr [rax + 8], r15",
           0x12F: "mov qword ptr [rax + 0x10], 1", 0x137: "mov qword ptr [rbx + 8], r14",
           0x13B: "mov qword ptr [rbx + 0x10], r12", 0x13F: "mov qword ptr [rbx + 0x18], rax",
           0x177: "mov qword ptr [rbx], rax"})
    g.call(0x66, 0x1DBE700)
    g.call(0x81, 0x1DF1480)
    g.call(0x11D, 0x6355830)
    g.branch(0x77, "jne", 0xDB)
    g.branch(0x9C, "jne", 0x50)
    g.branch(0xF2, "jne", 0x118)
    g.origins(0xA1, "r13", 0x3F)
    require(g.binary.rela[via_rip(g.at(0x3F))] == (8, grow.start) and via_rip(g.at(0x143)) == SPARE,
            "growth or spare table")
    g.word(0xED, 0x30, 0xE)
    a = graph(0x1DBE700)
    a.ops({0x7D: "cmp r11d, 0x5d", 0x83: "mov byte ptr [rcx + 1], 0",
           0x89: "cmp byte ptr [rsi + 8], 0", 0x8F: "mov byte ptr [rsi + 8], 0",
           0x93: "mov byte ptr [rcx + 1], 1", 0xFF: "xor eax, eax", 0x101: "mov byte ptr [rcx], al"})
    u = graph(0x1DF1480)
    u.ops({0x8C: "add dil, 0xd0", 0x90: "cmp dil, 0xa", 0x9E: "mov edx, 1",
           0xFD: "cmp rax, 0x100", 0x111: "cmp rax, 0x100", 0x119: "mov byte ptr [rbx + 1], al",
           0x11C: "xor eax, eax", 0x11E: "mov byte ptr [rbx], al"})
    u.call(0xA3, 0x1D76380)
    k = graph(0x3F82FB0)
    k.ops({0x148: "mov qword ptr [rsp + 0x10], 0", 0x15A: "xor ebx, ebx",
           0x189: "inc rbx", 0x1D4: "cmp rbx, qword ptr [rsp + 0x10]",
           0x1DB: "lea rdi, [rsp + 0x10]", 0x1E0: "call rbp",
           0x324: "mov r13, qword ptr [rsp + 0x10]", 0x32E: "mov rbx, qword ptr [rsp + 0x20]",
           0x333: "cmp rbx, r13"})
    k.branch(0x336, "jne", 0x3E9)
    k.origins(0x1E0, "rbp", 0x169)
    require(k.binary.rela[via_rip(k.at(0x169))] == (8, grow.start) and via_rip(k.at(0x41E)) == SPARE,
            "second spare context")
    require(table(1, 2, 8) == SPARE, "one-element spare-capacity counterexample")


def json_path(graph):
    """A conditional path for extraData through the first JSON decoder's normal success copies."""
    key = graph(0x22E19D0)
    require(key.tables[key.start+0x1F]["entries"][len(b"extraData")-5] == key.start+0x79,
            "name comparison length")
    key.ops({3: "add rdx, -5", 0xD3: "movabs rcx, 0x7461446172747865", 0xDD: "xor rcx, qword ptr [rsi]",
             0xE0: "movzx edx, byte ptr [rsi + 8]", 0xE4: "xor rdx, 0x61", 0xE8: "or rdx, rcx",
             0xF1: "mov cl, 0xc", 0xF3: "mov byte ptr [rax + 1], cl", 0xF6: "mov byte ptr [rax], 0"})
    key.branch(0xEB, "jne", 0x389)
    x = graph(0x1E7A3E0)
    require(x.tables[x.start+0x2B0]["entries"][12] == x.start+0x486, "extraData switch")
    x.call(0x287, key.start)
    x.ops({0x29A: "movzx eax, byte ptr [rsp + 0x941]", 0x486: "cmp qword ptr [rsp], 0",
           0xD57: "cmp rsi, 0x3a", 0xD6F: "lea rdi, [rsp + 0x1f0]", 0xD7F: "mov rbp, qword ptr [rsp + 0x1f0]",
           0xD87: "mov r12, qword ptr [rsp + 0x1f8]", 0xDA0: "lea rax, [rsp + 0x1f2]",
           0xDA8: "movups xmm0, xmmword ptr [rax + 0xe]", 0xDAC: "movaps xmmword ptr [rsp + 0x30], xmm0",
           0xDB8: "lea rbx, [rsp + 0x18]", 0xDCF: "mov qword ptr [rsp], rbp",
           0xDD3: "mov qword ptr [rsp + 8], r12", 0xDD8: "movaps xmm0, xmmword ptr [rsp + 0x30]",
           0xDDD: "movups xmmword ptr [rbx - 8], xmm0", 0x1BBB: "cmp qword ptr [rsp], 0",
           0x33ED: "movups xmm0, xmmword ptr [rsp]", 0x33F1: "movups xmm1, xmmword ptr [rsp + 0x10]",
           0x33F6: "movups xmmword ptr [rsp + 0x690], xmm1", 0x33FE: "movups xmmword ptr [rsp + 0x680], xmm0"})
    x.call(0xD7A, 0x1DF0D80)
    x.stable(0xDDD, 0x1BCA, 0, 32)
    x.stable(0x1BDB, 0x33ED, 0, 32)
    for a, call, child, at, copies, stages, last in (
            (0x1E7A3E0, 0xD7A, 0x1DF0D80, 0x1F0,
             ((0x2341, 0x300, 0x940, 0x640), (0x2367, 0x300, 0x1F0, 0x940), (0x244B, 0x2F0, 0xEF8, 0x200)),
             ((0x33FE, 0x2341, 0x680), (0x2341, 0x2367, 0x980), (0x2367, 0x244B, 0x230),
              (0x244B, 0x23C8, 0xF28)), (0x23B7, 0x23C8, 0xEF8, 0x2F0)),
            (0x1E9D640, 0x5E1, 0x1E7A3E0, 0x58,
             ((0x810, 0x2F0, 0x390, 0x68), (0x7BB, 0x310, 0xCB8, 0x390)),
             ((0x5E1, 0x810, 0x98), (0x810, 0x489, 0x3C0), (0x489, 0x4AC, 0x3C0),
              (0x4AC, 0x7BB, 0x3C0), (0x7BB, 0x7DC, 0xCE8)), (0x7CB, 0x7DC, 0xCB8, 0x310)),
            (0x1E8B2F0, 0x4C3, 0x1E9D640, 0x90,
             ((0x542, 0x310, 0x778, 0xA0), (0x6B9, 0x320, 0x400, 0x768), (0xA48, 0x358, 0xDE0, 0x410)),
             ((0x4C3, 0x542, 0xD0), (0x542, 0x6B9, 0x7A8), (0x6B9, 0x96A, 0x440),
              (0x96A, 0x990, 0x440), (0x990, 0xA48, 0x440), (0xA48, 0xA69, 0xE10)),
             (0xA58, 0xA69, 0xDE0, 0x358)),
            (0x22EB590, 0x154, 0x1E8B2F0, 0x20,
             ((0x194, 0x368, 0x3A0, 0x20), (0x294, 0x358, 0x720, 0x3B0)),
             ((0x154, 0x194, 0x60), (0x194, 0x294, 0x3E0), (0x294, 0x2B7, 0x750)), None)):
        g = graph(a)
        g.call(call, child)
        require(g._origin(a+call, "rdi") == {at}, "JSON out parameter")
        for args in copies:
            g.copy(*args)
        for src, dst, field in stages:
            g.stable(src, dst, field, 32)
        if last:
            lea, pc, src, length = last
            g.call(pc, "memcpy")
            g.ops({lea: "lea rdi, [rbx + 0x10]"})
            require(g._origin(a+lea, "rbx") == {"rdi"} and g._origin(a+pc, "rsi") == {src}
                    and g._origin(a+pc, "rdx") == {length}, "JSON final copy")
        else:
            g.call(0x2B7, ADMIT)
            g.ops({0x2AF: "lea rsi, [rsp + 0x710]"})
    for a, off, dest in ((0x4212D60, 0x2AE, ADMIT), (0x4212D60, 0x154, 0x4070C00),
                         (0x4070C00, 0x4C3, 0x401BB80), (0x401BB80, 0x5EF, 0x4056950),
                         (0x4056950, 0xD7A, 0x3F82FB0)):
        graph(a).call(off, dest)
