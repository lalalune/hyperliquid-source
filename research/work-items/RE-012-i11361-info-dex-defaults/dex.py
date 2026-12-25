"""RE-012 #11361 and #3921. Offline #115 defaulted DEX map visitor checks. MIT."""

from hashlib import sha256
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-012-i11361-web-data-user"))
import verify as v

x = v.x
USERS = (7, 9, 11, 18)
REQUIRED = (32, 38)
CALLEES = (0x211EF80, 0x200DF20, 0x2122730, 0x1FEF1D0)


def request(image, slot):
    def read(at, size):
        offset = image.offset(at)
        return image.blob[offset:offset + size]

    assert read(0x273EC46, 16).hex() == "488d0d5f5aebfd486304814801c8ffe0"
    name = 0x643A9E0 + 16 * slot
    size, = struct.unpack("<Q", read(name + 8, 8))
    label = read(image.relative()[name], size).decode()
    delta, = struct.unpack("<i", read(0x5F46AC + 4 * slot, 4))
    arm = 0x5F46AC + delta
    assert read(arm, 9).hex() == "488d7424284889dfe8"
    entry = x.decode(read, arm + 8).target
    _, end = image.exact_fde(entry)
    print(slot, label, hex(arm), hex(entry), hex(end), sha256(read(entry, end - entry)).hexdigest())
    return entry


def field(mem, ptr, value, owned=False):
    if value is None:
        return struct.pack("<B31x", 18)  # Unit
    if type(value) is bool:
        return struct.pack("<BB30x", 0, value)
    if type(value) is int:
        return struct.pack("<B7xQ16x", 4, value)
    mem.put_bytes(ptr, value)
    if owned:
        return struct.pack("<B7xQQQ", 12, len(value), ptr if value else 1, len(value))
    return struct.pack("<B7xQQ8x", 13, ptr, len(value))


def replay(image, start, items, *, patches=None):
    vm = x.Machine(image, patches)
    vm.real = set(v.CALLEES) | set(CALLEES)
    mem = vm.memory
    mem.reset(0x800)
    out, content, pair = (x.HEAP_BASE + n * 256 for n in range(3))
    mem.put_bytes(content, struct.pack("<B7xQQQ", 21, len(items), pair, len(items)))
    for i, (key, value) in enumerate(items):
        ptr = pair + (i + 1) * 256
        mem.put_bytes(pair + 64 * i, field(mem, ptr, key))
        mem.put_bytes(pair + 64 * i + 32, field(mem, ptr + 128, value, key != b"user"))

    def missing(machine):
        field_ref = mem.read(machine.regs[x.RSI], 8)
        assert mem.bytes_at(machine.regs[x.RDI], 16) == b"\x0fmissing field `"
        assert mem.read(field_ref + 8, 8) == 3
        assert mem.bytes_at(mem.read(field_ref, 8), 3) == b"dex"
        machine.regs[x.RAX] = v.MISSING

    def bad_type(machine):
        machine.regs[x.RAX] = v.TYPE

    vm.calls = {0x21D8EB0: lambda _: None, 0x2823920: lambda _: None, 0x2E31FB0: missing}
    for slot in (v.HEX, v.BAD_TYPE):
        mem.statics[slot] = image.relative()[slot]
    vm.slots[image.relative()[v.BAD_TYPE]] = bad_type
    assert vm.run(start, {x.RDI: out, x.RSI: content}) == out
    return vm, out


def check(image):
    for slot in (3, 7, 9, 11, 18, 31, 32, 34, 38):
        start = request(image, slot)
        sibling = []
        if slot in USERS:
            sibling = [(b"user", b"0x" + b"12" * 20)]
        if slot == 34:
            sibling = [(b"id", 1)]
        default = v.MISSING if slot in REQUIRED else b""
        cases = [
            ("absent", sibling, default),
            ("empty", sibling + [(b"dex", b"")], b""),
            ("named", [(b"dex", b"xyz")] + sibling, b"xyz"),
            ("null", sibling + [(b"dex", None)], v.TYPE),
            ("boolean", [(b"dex", False)] + sibling, v.TYPE),
            ("case", [(b"Dex", None)] + sibling, default),
        ]
        if sibling:
            cases.append(("null-first", [(b"dex", None)] + sibling, v.TYPE))
        for label, items, expected in cases:
            vm, out = replay(image, start, items)
            mem = vm.memory
            tag = mem.read(out, 8)
            if tag == v.ERROR:
                actual = mem.read(out + 8, 8)
                assert actual in (v.MISSING, v.TYPE)
            else:
                assert tag == (1 << 63) + slot - 1
                size = mem.read(out + 24, 8)
                actual = mem.bytes_at(mem.read(out + 16, 8), size) if size else b""
            print(" ", label, hex(tag), repr(actual), vm.steps)
            assert actual == expected
            assert (0x200DF20 in vm.seen) == (label not in ("absent", "case"))
        # A one-bit change in the tag bias makes the owned string miss the string table.
        assert image.blob[image.offset(0x200DF38)] == 0xF4
        vm, out = replay(image, start, [(b"dex", b"xyz")] + sibling, patches={0x200DF38: 0xF0})
        assert vm.memory.read(out, 8) == v.ERROR and vm.memory.read(out + 8, 8) == v.TYPE
        print("  0x200df38 f4->f0 named string refused")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    print("Linux x86-64 #115", v.DIGEST)
    check(x.load_image(expected=v.DIGEST))
