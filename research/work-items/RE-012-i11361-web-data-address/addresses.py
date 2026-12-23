"""RE-012 #11361 and #3921. Node #115 WebData address replay, offline. MIT."""

import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-012-i11361-web-data-user"))
import verify as v


def owned(image, entry, text):
    """Replay the other serde string representation, needed after JSON unescaping."""
    x = v.x
    vm = x.Machine(image)
    mem = vm.memory
    mem.reset(0x500)
    out, content, pair, key, data = (x.HEAP_BASE + n * 256 for n in range(5))
    mem.put_bytes(content, struct.pack("<B7xQQQ", 21, 1, pair, 1))
    mem.put_bytes(pair, struct.pack("<B7xQQ8xB7xQQQ", 13, key, 4, 12, len(text), data, len(text)))
    mem.put_bytes(key, b"user")
    mem.put_bytes(data, text)

    def release(machine):
        assert machine.regs[x.RDI] == data and machine.regs[x.RSI] == len(text)

    def mark(value):
        def error(machine):
            machine.regs[x.RAX] = value
        return error

    vm.real = set(v.CALLEES)
    for slot in (v.HEX, 0x64DF4A0):
        mem.statics[slot] = image.relative()[slot]
    vm.slots[image.relative()[0x64DF4A0]] = release
    vm.calls = {
        0x21D8EB0: lambda _: None,
        0x2823920: lambda _: None,
        0x2CF1300: mark(v.LENGTH),
        0x2E31DA0: mark(v.DIGIT),
    }
    assert vm.run(entry, {x.RDI: out, x.RSI: content}) == out
    assert {0x1FEE961, 0x26FA2A0, 0x1FEEA4F} <= vm.seen
    tag = mem.read(out, 8)
    if tag == v.ERROR:
        value = mem.read(out + 8, 8)
        assert value in (v.LENGTH, v.DIGIT)
    else:
        assert tag == (1 << 63) + (entry == v.V3)
        if entry == v.V2:
            assert mem.read(out + 8, 1) == 1
        value = mem.bytes_at(out + (9 if entry == v.V2 else 8), 20)
    return value, vm


def replay(image, text):
    results = []
    for entry in (v.V2, v.V3):
        borrowed, _, vm = v.observe(image, entry, text)
        assert {0x1FEEA1A, 0x26FA2A0} <= vm.seen
        copied, other = owned(image, entry, text)
        for machine in (vm, other):
            assert (0x2EABCE0 in machine.seen) == (borrowed != v.LENGTH)
        results.extend((borrowed, copied))
    assert len(set(results)) == 1, (text, results)
    return results[0]


def display(value):
    if isinstance(value, bytes):
        return value.hex()
    return {v.LENGTH: "length", v.DIGIT: "digit"}[value]


def check(image):
    v.identify(image)
    digits = b"aF" * 20
    decoded = bytes([0xAF]) * 20
    cases = [
        (b"0x" + digits, decoded),
        (digits, decoded),
        (b"0X" + digits, v.LENGTH),
        (digits[1:], v.LENGTH),
        (b"0" + digits, v.LENGTH),
        (b"0x0" + digits, v.LENGTH),
        (b"0xA\tB\nC\rD E" + b" " * 31, bytes([0xAB, 0xCD]) + bytes(18)),
        (b" " * 40, bytes(20)),
        (b"12" * 20 + b" ", v.LENGTH),
        (b"1" * 38 + "é".encode(), v.DIGIT),
    ]
    cases.extend((b"1" * 39 + bytes([byte]), v.DIGIT) for byte in (0, 11, 12, 103, 95))
    for text, expected in cases:
        actual = replay(image, text)
        print(repr(text), display(actual))
        assert actual == expected
    accepted = []
    outcomes = hashlib.sha256()
    for byte in range(128):
        text = b"1" + bytes([byte]) + b"23" * 19
        result = replay(image, text)
        if isinstance(result, bytes):
            accepted.append(byte)
        single = replay(image, bytes([byte]) + b" " * 39)
        assert single == (bytes(20) if isinstance(result, bytes) else v.DIGIT)
        print("ASCII", byte, display(result), display(single))
        outcomes.update((display(result) + "\n").encode())
    print("ASCII accepted", bytes(accepted), "outputs SHA256", outcomes.hexdigest())
    assert bytes(accepted) == b"\t\n\r 0123456789ABCDEFabcdef"
    for va, xor, text, changed in (
        (0x26FA2AE, 32, b"0X" + digits, decoded),
        (0x26FA317, 1, digits, v.LENGTH),
        (0x2EABD04, 1, b" " * 40, v.DIGIT),
    ):
        byte = image.blob[image.offset(va)]
        result, _, _ = v.observe(image, v.V2, text, patches={va: byte ^ xor})
        assert result == changed and result != v.observe(image, v.V2, text)[0]
        print("one-bit control", hex(va), hex(byte), hex(byte ^ xor), display(result))
    print(len(cases) + 256, "inputs x 2 map visitors x 2 string representations")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    print("Linux x86-64 #115", v.DIGEST)
    check(v.x.load_image(expected=v.DIGEST))
