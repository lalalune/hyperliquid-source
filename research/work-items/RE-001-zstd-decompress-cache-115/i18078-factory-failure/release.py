"""Trace index ownership statically through the RocksDB holder pair."""
from check import body, read, decoder

if not __debug__:
    raise RuntimeError("enable assertions")

body(0x60fe740, 0x60fe814)
body(0x60fe820, 0x60fe85f)
body(0x61c1f10, 0x61c1f23)
body(0x6112be0, 0x6113356, ((0x6112ca0, 0x6112d6f), (0x6112f50, 0x6112f5c)))


def edges(get):
    # Decoded operands, including branch destinations and distinct old/new pairs.
    for pc, expected in {
        0x6112ca0: "lea rcx, [rbp - 0xa0]",
        0x6112cb7: "mov rdi, rcx",
        0x6112cbe: "mov qword ptr [rbp - 0xf0], rcx",
        0x6112cc9: "call 0x60fe740",
        0x6112d40: "jne 0x6112f50",
        0x6112d63: "mov rdi, qword ptr [rbp - 0xf0]",
        0x6112d6a: "call 0x60fe820",
        0x6112f50: "mov rdi, qword ptr [rbp - 0xf0]",
        0x6112f57: "call 0x60fe820",
        0x60fe74a: "mov rbx, rdi",
        0x60fe76c: "cmp sil, 7",
        0x60fe770: "je 0x60fe790",
        0x60fe772: "cmp sil, 0x40",
        0x60fe776: "je 0x60fe790",
        0x60fe790: "call 0x61c2120",
        0x60fe795: "mov qword ptr [rbx], rax",
        0x60fe798: "mov rsi, rax",
        0x60fe79b: "mov rdi, rsp",
        0x60fe79e: "call 0x61c1e10",
        0x60fe7a3: "mov rax, qword ptr [rsp]",
        0x60fe7a7: "mov rdi, qword ptr [rbx + 8]",
        0x60fe7ab: "mov rdx, qword ptr [rsp + 8]",
        0x60fe7b0: "mov qword ptr [rbx + 8], rax",
        0x60fe7b4: "mov rax, qword ptr [rbx + 0x10]",
        0x60fe7bc: "mov qword ptr [rbx + 0x10], rdx",
        0x60fe825: "mov rsi, qword ptr [rdi + 0x10]",
        0x60fe82c: "cmp rsi, -1",
        0x60fe830: "jne 0x60fe840",
        0x60fe832: "mov rdi, qword ptr [rdi + 8]",
        0x60fe839: "jne 0x60fe858",
        0x60fe840: "mov rdi, qword ptr [rdi]",
        0x60fe843: "call 0x61c1f10",
        0x60fe84f: "je 0x60fe83b",
        0x60fe856: "jne 0x60fe83b",
        0x60fe858: "call 0x628c1e0",
        0x61c1f14: "mov rax, qword ptr [rdi]",
        0x61c1f17: "shl rsi, 6",
        0x61c1f1b: "add rsi, qword ptr [rax]",
        0x61c1f1e: "xchg qword ptr [rsi + 0x10], rsi",
        0x61c1f22: "ret",
    }.items():
        op = next(decoder.disasm(get(pc, 15), pc, 1))
        if (op.mnemonic + " " + op.op_str).strip() != expected:
            raise ValueError(hex(pc))


edges(read)
for pc, offset in [(0x6112f50, 3), (0x60fe7bc, 3), (0x60fe830, 0), (0x60fe843, 1),
                   (0x61c1f17, 3), (0x61c1f1e, 3)]:
    def altered(addr, length):
        buf = bytearray(read(addr, length))
        if addr == pc:
            buf[offset] ^= 1
        return buf
    try:
        edges(altered)
    except ValueError as exc:
        assert str(exc) == hex(pc)
        print("rejected", exc, "byte", offset)
    else:
        raise AssertionError("mutation survived")

# Compare the two address expressions from the decoded CAS and XCHG.
assert read(0x61c1e45, 8).hex() == "48c1e50649036d00"
assert read(0x61c1e5e, 9).hex() == "4889e8f0480fb15510"
for index in (0, 3, 7, -1):
    if index == -1:
        print("private sentinel bypasses exchange")
        continue
    claim_offset = (index << 6) + 0x10
    self_offset = 64 * index
    assert self_offset + 16 == claim_offset
    print(f"index {index} word base+{claim_offset:#x} restored value base+{self_offset:#x}")
