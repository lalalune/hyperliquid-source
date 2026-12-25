# SPDX-License-Identifier: MIT
"""Selected node #115 producer and cleanup observations. No helper coverage."""
import capstone as cs
import struct

MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sample(t, va, expected):
    raw = t.body(va, t.fdes[va]["end"] - va)
    ins = {i.address-va: i for i in MD.disasm(raw, va)}
    assert sum(i.size for i in ins.values()) == len(raw)
    print(f"helper {va:#x} length {len(raw)} selected offsets")
    for k, pattern in sorted(expected.items()):
        i = ins[k]
        text = (i.mnemonic + " " + i.op_str).rstrip()
        print(f"{k:03x} {i.bytes.hex()} {text}")
        assert text == pattern
    return ins


def check(t):
    # Verify the source-side interpretation of tags and sizes against writers.
    for va in (0x2bb2ec0, 0x547d430, 0x547d910):
        assert t.fdes[va]["end"] - va == 1247
        sample(t, va, {
            0x20d: "mov byte ptr [rdi + 8], dl", 0x210: "mov qword ptr [rdi], 3",
            0x223: "mov qword ptr [rdi], 2", 0x22a: "mov byte ptr [rdi + 8], 0",
            0x29a: "mov byte ptr [rdi + 8], al", 0x29d: "mov qword ptr [rdi], 3",
            0x416: "mov qword ptr [rdi], 2", 0x41d: "mov byte ptr [rdi + 8], 1",
            0x44d: "mov word ptr [rdi + 0x1e], dx", 0x453: "mov dword ptr [rdi + 0x1a], eax",
            0x459: "movups xmmword ptr [rdi + 0x32], xmm0", 0x461: "mov byte ptr [rdi + 0x42], al",
            0x464: "mov qword ptr [rdi], 1", 0x46b: "mov qword ptr [rdi + 8], rbp",
            0x474: "mov byte ptr [rdi + 0x10], al", 0x47c: "mov qword ptr [rdi + 0x11], rax",
            0x480: "mov byte ptr [rdi + 0x19], 2", 0x484: "mov qword ptr [rdi + 0x20], rsi",
            0x488: "mov qword ptr [rdi + 0x28], rbx", 0x48c: "mov word ptr [rdi + 0x30], 1",
            0x492: "mov qword ptr [rdi + 0x48], r14", 0x49b: "mov qword ptr [rdi + 0x50], rax",
            0x49f: "mov qword ptr [rdi + 0x58], r12",
        })

    # Pair a representative ordinary inner call at +0 and +16 for each layout.
    for plain, prefixed, inner in [(0x2c3a5e0, 0x2c3b470, 0x22e8390),
                                   (0x558cc90, 0x558bb80, 0x5af2180),
                                   (0x5590380, 0x5591ce0, 0x5af3990)]:
        base = 0x374 if plain == 0x2c3a5e0 else 0x34d
        sample(t, plain, {0x27: "mov qword ptr [rsp + 0x28], rdi",
                          base: "mov rbx, qword ptr [rsp + 0x28]", base+5: "mov rdi, rbx",
                          base+11: f"call {inner:#x}"})
        if prefixed == 0x2c3b470:
            ins = sample(t, prefixed, {
                0x22: "mov qword ptr [rsp + 0x30], rdi", 0x91: "call 0x239e390",
                0x96: "cmp word ptr [rsp + 0xb0], 0x1a2", 0xa0: "jne 0x2c3b7e2",
                0x32e: "mov r12, qword ptr [rsp + 0x30]", 0x333: "lea rdi, [r12 + 0x10]",
                0x350: f"call {inner:#x}", 0x355: "xorps xmm0, xmm0", 0x358: "movaps xmmword ptr [r12], xmm0",
                0x37a: "mov r12, qword ptr [rsp + 0x30]", 0x3d9: "mov qword ptr [r12 + 8], 0",
                0x3e2: "mov qword ptr [r12], 1",
            })
            regs, pairs = {}, []
            for k, i in ins.items():
                if 0x372 <= k < 0x3d9 and k != 0x37a:
                    a, b = i.operands
                    assert i.mnemonic == "movaps"
                    if b.type == cs.CS_OP_MEM:
                        assert i.reg_name(b.mem.base) == "rsp" and not b.mem.index
                        regs[a.reg] = b.mem.disp
                    else:
                        assert i.reg_name(a.mem.base) == "r12" and not a.mem.index
                        pairs.append((a.mem.disp, regs.pop(b.reg)))
            assert not regs and sorted(pairs) == [(16+j, 0xb0+j) for j in range(0, 112, 16)]
            print("error output,stack", sorted(pairs))
        else:
            sample(t, prefixed, {
                0x29: "mov qword ptr [rsp + 0x38], rdi", 0x318: "mov rbx, qword ptr [rsp + 0x38]",
                0x3ec: "lea rdi, [rbx + 0x10]", 0x408: f"call {inner:#x}",
                0x40d: "xorps xmm0, xmm0", 0x410: "movaps xmmword ptr [rbx], xmm0",
                0x428: "mov rbx, qword ptr [rsp + 0x38]", 0x42d: "mov word ptr [rbx + 0x10], 0x186",
                0x433: "mov qword ptr [rbx + 8], 0", 0x43b: "mov qword ptr [rbx], 1",
            })

    # Every adjusted callee reads the same captured values. One early return
    # explicitly puts a variable reason at +2 next to tag 0x1a3.
    for va in (0x2c31c70, 0x55746e0, 0x5573d40):
        local = 0x1b0 if va == 0x2c31c70 else 0x260
        sample(t, va, {
            0x17: "mov qword ptr [rsp + 8], rdi", 0x1c: "mov rax, qword ptr [rdx + 0xa8]",
            0x2b: "mov rax, qword ptr [rdx + 0xb0]", 0x3e: "mov r14, qword ptr [rdx + 0x48]",
            0x42: "mov rbx, qword ptr [rdx + 0x50]", 0x46: "mov r13, qword ptr [rdx + 0x60]",
            0x56: "mov eax, dword ptr [rdx + 0xd0]", 0x60: "movups xmm0, xmmword ptr [rdx + 0xc0]",
            0x6c: "mov rax, qword ptr [rdx + 0xb8]", 0xdf: "call 0x369d2c0",
            0xe4: f"cmp byte ptr [rsp + {local:#x}], 1", 0xec: f"jne {va+0x150:#x}",
            0xee: f"movzx eax, byte ptr [rsp + {local+1:#x}]", 0xf6: "mov r15, qword ptr [rsp + 8]",
            0xfb: "mov byte ptr [r15 + 2], al", 0xff: "mov word ptr [r15], 0x1a3",
        })
    for va, ok, error in [(0x562da70, 0x5625690, 0x5630000), (0x2c92f40, 0x2c89630, 0x2c94f00)]:
        sample(t, va, {
            0: "movzx eax, word ptr [rdi]", 3: "cmp eax, 0x1a3", 8: f"je {va+26:#x}",
            10: "cmp eax, 0x1a2", 15: f"jne {va+27:#x}", 17: "add rdi, 8",
            21: f"jmp {ok:#x}", 26: "ret", 27: f"jmp {error:#x}",
        })
    sample(t, 0x5625690, {0x26: "lea r12, [rdi + 0x288]", 0x30: "call 0x5b13310",
                          0x42: "imul rsi, rax, 0x288"})
    sample(t, 0x2c92600, {
        0: "mov rcx, qword ptr [rdi]", 3: "lea rax, [rdi + 0x10]", 7: "or rcx, qword ptr [rdi + 8]",
        11: "jne 0x2c9261d", 13: "cmp word ptr [rax], 0x1a2", 18: "jne 0x2c9261d",
        20: "add rdi, 0x18", 24: "jmp 0x2c89630", 29: "mov rdi, rax", 32: "jmp 0x2c94f00",
    })
    ins = sample(t, 0x2c74c60, {
        0x17: "cmp word ptr [rcx], 0x1a3", 0x1c: "jne 0x2c74dd1", 0x22: "mov byte ptr [rsi + 0x7bc], 0",
        0x29: "cmp byte ptr [rdx], 1", 0x37: "mov eax, dword ptr [rdx + 0x11]",
        0x3e: "movups xmm0, xmmword ptr [rdx + 1]", 0x47: "mov r15, qword ptr [rsi + 0xb78]",
        0xb0: "mov edx, 0x14", 0x10b: "add rdx, 0xb78", 0x159: "call 0x26dc590",
        0x163: "mov edi, 9", 0x16b: "call qword ptr [rip + 0x38700d7]",
        0x1c9: "call 0x2c92f40", 0x1d1: "call 0x63f0a50",
    })
    call = ins[0x16b]
    slot = call.address + call.size + call.disp
    assert slot == 0x64e4ea8 and t.slots[slot] == "0x4524e40"
    print("separate report slot", hex(slot), t.slots[slot])

    # The separate reset and inline restriction helper both compare 20-byte keys.
    tree = sample(t, 0x51d3200, {
        0x14: "mov r15, qword ptr [rdi]", 0x2d: "mov r13, qword ptr [rip + 0x130c91c]",
        0x34: "movzx eax, word ptr [r15 + 0xe6]", 0x6e: "mov edx, 0x14",
        0x76: "call r13", 0x89: "add r12, 0x14", 0x96: "je 0x51d32c4",
        0xc4: "mov al, 1", 0xc6: "jmp 0x51d33de", 0x16f: "call 0x4c39500",
        0x1b0: "cmp rcx, 0xb", 0x1d8: "inc qword ptr [rsi + 0x10]", 0x1dc: "xor eax, eax",
    })
    for i in (tree[0x2d], ins[0xba]):
        assert i.address + i.size + i.disp == 0x64dfb50
    dynamic = list(t._symtab(".dynsym", ".dynstr"))
    section = t.secs[".rela.dyn"]
    pos = section["offset"]
    entries = struct.iter_unpack("<QQq", t.data[pos:pos+section["size"]])
    (idx,) = [info >> 32 for at, info, add in entries if (at, info & 0xffffffff, add) == (0x64dfb50, 6, 0)]
    assert dynamic[idx][0] == "memcmp"
    print("tree compare slot", hex(0x64dfb50), idx, dynamic[idx][0])

    # Resolve the direct unwind call through the actual PLT and dynamic symbol.
    plt = 0x63f0a50
    pos = t._offset(".plt", plt)
    stub = t.data[pos:pos+6]
    assert stub[:2] == b"\xff\x25"
    slot = plt + 6 + struct.unpack_from("<i", stub, 2)[0]
    section = t.secs[".rela.plt"]
    pos = section["offset"]
    entries = struct.iter_unpack("<QQq", t.data[pos:pos+section["size"]])
    (idx,) = [info >> 32 for at, info, add in entries if (at, info & 0xffffffff, add) == (slot, 7, 0)]
    name, _, _ = dynamic[idx]
    assert (slot, name) == (0x64ee178, "_Unwind_Resume")
    print("PLT", hex(plt), stub.hex(), hex(slot), idx, name)
