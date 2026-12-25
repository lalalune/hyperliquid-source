"""Static zero-length branch to D2. Calls assumed to return normally."""
from check import body, decoder, read

if not __debug__:
    raise RuntimeError("enable assertions")
body(0x61bd4f0, 0x61bd53b)
body(0x616c010, 0x616d021, ((0x616c33b, 0x616c3e5), (0x616c41f, 0x616c459),
                           (0x616cf99, 0x616cfb5)))
body(0x620dd50, 0x620dd5a)
body(0x61cf670, 0x61cf767)
body(0x60fd030, 0x60fd099)


def verify(get):
    def op(pc):
        return next(decoder.disasm(get(pc, 15), pc, 1))

    def require(pc, expected):
        ins = op(pc)
        if (ins.mnemonic + " " + ins.op_str).strip() != expected:
            raise ValueError(hex(pc))

    for pc, expected in {
        0x616c108: "add rax, rdx", 0x616c10b: "cmp rdx, rax",
        0x616c10e: "jae 0x616c11c", 0x616c137: "call 0x61bd4f0",
        0x61bd4f7: "cmp rdi, rsi", 0x61bd4fa: "jae 0x61bd538",
        0x61bd538: "xor eax, eax", 0x61bd53a: "ret",
        0x616c13f: "test rax, rax", 0x616c142: "je 0x616c41f",
        0x616c42b: "cmp al, 7", 0x616c42d: "jne 0x616cf99",
        0x616cf99: "ja 0x616cfa8", 0x616cfa8: "cmp al, 0x40",
        0x616cfaa: "je 0x616c33b", 0x616c43a: "call 0x620dd50",
        0x620dd54: "mov eax, 0x290a", 0x616c446: "mov edx, eax",
        0x616c44d: "cmp edx, 0x31f", 0x616c453: "ja 0x616c33b",
        0x616c023: "mov r12, rdi", 0x616c368: "mov esi, 2",
        0x616c36d: "mov rdi, r12", 0x616c39b: "call 0x61cf670",
        0x61cf695: "mov byte ptr [rdi], sil", 0x616c3e4: "ret",
        0x6112ce0: "lea r15, [rbp - 0xb0]", 0x6112cf3: "mov rdi, r15",
        0x6112d20: "mov rdi, rbx", 0x6112d24: "mov rsi, r15",
        0x6112d27: "call 0x60fd030", 0x60fd035: "movzx eax, byte ptr [rsi]",
        0x60fd038: "mov byte ptr [rdi], al", 0x60fd078: "mov qword ptr [rsi + 8], 0",
        0x6112d36: "je 0x6112d3d", 0x6112d3d: "cmp byte ptr [rbx], 0",
        0x6112d40: "jne 0x6112f50", 0x6112f57: "call 0x60fe820",
    }.items():
        require(pc, expected)

    # Follow decoded targets, enumerating both temporary string cleanup arms.
    for kind in (7, 64):
        for inline in (True, False):
            taken = {0x616c10e: True, 0x616c142: True, 0x616c42d: kind != 7,
                     0x616cf99: kind > 7, 0x616cfaa: kind == 64,
                     0x616c453: int(op(0x620dd54).op_str.split(", ")[1], 0) > 0x31f,
                     0x616c3ab: inline, 0x616c3cd: False}
            pc = 0x616c0f0
            calls = []
            for _ in range(100):
                ins = op(pc)
                if ins.mnemonic == "ret":
                    assert pc == 0x616c3e4
                    break
                if ins.mnemonic == "call":
                    calls.append(int(ins.op_str, 0))
                if ins.mnemonic.startswith("j") and taken[pc]:
                    pc = int(ins.op_str, 0)
                else:
                    pc += ins.size
            else:
                raise AssertionError("no return")
            expected = [0x61bd4f0] + ([0x620dd50] if kind == 7 else [])
            expected += [0x5d8b3c0, 0x61cf670] + ([] if inline else [0x63f0d80])
            assert calls == expected
            if get is read:
                print("size=0 kind", kind, "inline", inline, "calls", *map(hex, calls), "ret", hex(pc))


verify(read)
for bad, offset in [(0x61bd4fa, 0), (0x616c142, 1), (0x620dd54, 2), (0x616cfaa, 1),
                    (0x616c368, 1), (0x61cf695, 2), (0x60fd038, 1), (0x6112d40, 1)]:
    def changed(pc, size):
        data = bytearray(read(pc, size))
        if pc == bad:
            data[offset] ^= 1
        return data
    try:
        verify(changed)
    except ValueError as exc:
        assert str(exc) == hex(bad)
        print("rejected", exc, "byte", offset)
    else:
        raise AssertionError(hex(bad))
