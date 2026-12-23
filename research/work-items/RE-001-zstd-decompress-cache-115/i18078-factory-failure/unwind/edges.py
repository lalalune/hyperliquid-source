"""RE-001 #18078. Decode cleanup-only GCC call-site ranges in #115."""
from check import body, decoder, read, unpack_from

if not __debug__:
    raise RuntimeError("enable assertions")


def ranges(get, fde, base):
    assert get(fde+16, 1) == b'\x04'
    a = fde+17+unpack_from("<i", get(fde+17, 4))[0]
    head = get(a, 4)
    assert head[:3] == b'\xff\xff\x01' and head[3] < 128
    raw = get(a+4, head[3])
    print(f"LSDA {a:x}", (head+raw).hex())
    numbers = []
    value = shift = 0
    for b in raw:
        value |= (b & 127) << shift
        shift += 7
        if b < 128:
            numbers.append(value)
            value = shift = 0
    assert not shift and len(numbers) % 4 == 0
    rows = []
    for j in range(0, len(numbers), 4):
        off, size, pad, action = numbers[j:j+4]
        lo = base + off
        assert not action and size and (not rows or rows[-1][1] <= lo)
        rows.append((lo, lo+size, base+pad if pad else 0))
        print(f"[{lo:x},{lo+size:x}) -> {rows[-1][2]:x}")
    return rows


def landing(rows, pc):
    return next((p for lo, hi, p in rows if lo <= pc < hi), None)


def walk(get, pc, branches):
    calls = []
    for _ in range(40):
        op = next(decoder.disasm(get(pc, 15), pc, 1))
        print(f"{pc:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
        if op.mnemonic == "call":
            calls.append(int(op.op_str, 0))
            if calls[-1] == 0x63f0a50:
                return calls
        if op.mnemonic == "jmp" or (op.mnemonic.startswith("j") and branches[pc]):
            pc = int(op.op_str, 0)
        else:
            pc += op.size
    raise ValueError("missing resume")


if __name__ == "__main__":
    ctor = body(0x60fe740, 0x60fe814, ((0x60fe790, 0x60fe7c0),))
    outer = body(0x6112be0, 0x6113356, ((0x6112ca0, 0x6112d63),))

    def verify(get):
        c = ranges(get, ctor, 0x60fe740)
        o = ranges(get, outer, 0x6112be0)
        assert c[0] == (0x60fe790, 0x60fe7a3, 0x60fe7fc)
        assert o[:2] == [(0x6112cc9, 0x6112cce, 0x6113337),
                         (0x6112d1a, 0x6112d63, 0x611332e)]
        assert landing(c, 0x60fe7a3) is None and landing(o, 0x6112d63) is None
        for pc, expected in {
            0x60fe79e: "call 0x61c1e10", 0x60fe7bc: "mov qword ptr [rbx + 0x10], rdx",
            0x60fe7d7: "mov rdi, qword ptr [rbx + 8]", 0x60fe7de: "je 0x60fe7e7",
            0x6112cbe: "mov qword ptr [rbp - 0xf0], rcx", 0x6112cc9: "call 0x60fe740",
            0x6112d1a: "call 0x616c010", 0x61132e2: "mov rdi, qword ptr [rbp - 0xf0]",
            0x61132e9: "call 0x60fe820", 0x6113335: "jmp 0x61132e2",
            0x6113345: "jmp 0x61132ee",
        }.items():
            op = next(decoder.disasm(get(pc, 15), pc, 1))
            assert op.mnemonic+" "+op.op_str == expected, hex(pc)
        resume = [0x63f0a50]
        assert walk(get, landing(c, 0x60fe7a2), {0x60fe7de: True, 0x60fe7f5: True}) == resume
        for ip, prefix in [(0x6112cce, []), (0x6112d1f, [0x60fe820])]:
            print(f"return IP {ip:x}")
            assert walk(get, landing(o, ip-1), {
                0x61132f5: True, 0x611330f: False, 0x611331e: True
            }) == prefix + [0x60e8a40] + resume

    import contextlib
    verify(read)
    for addr in (0x424a85, 0x42538d, 0x425392, 0x60fe7df, 0x61132e5, 0x61132ea,
                 0x6113336, 0x6113346):
        def changed(pc, size):
            data = bytearray(read(pc, size))
            if pc <= addr < pc+size:
                data[addr-pc] ^= 1
            return bytes(data)
        try:
            with contextlib.redirect_stdout(None):
                verify(changed)
        except AssertionError:
            print(f"rejected bit 0 at {addr:x}")
        else:
            raise RuntimeError(hex(addr))
