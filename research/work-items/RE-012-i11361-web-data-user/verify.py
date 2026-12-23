"""RE-012 #11361 and #3921. Offline #115 WebData visitor observations. MIT."""

import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import x86_115 as x

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
V2, V3 = 0x1FD11D0, 0x1FD8330
HEX, BAD_TYPE = 0x64E0BD0, 0x64E0900
CALLEES = (0x200A240, 0x21224D0, 0x2122E30, 0x1FEE910, 0x26FA2A0,
           0x2EABCE0, 0x21DEF40, 0x21DF140, 0x21DEE30)
ERROR = (1 << 63) + 0x36
MISSING, TYPE, LENGTH, DIGIT = range(0x70001000, 0x70001004)


def identify(image):
    def read(at, size):
        off = image.offset(at)
        return image.blob[off:off + size]

    def rip(at, prefix):
        assert read(at, 3) == prefix
        return at + 7 + struct.unpack("<i", read(at + 3, 4))[0]

    for start in (0x273EBC0, V2, V3, *CALLEES):
        _, end = image.exact_fde(start)
        print("FDE", hex(start), hex(end), hashlib.sha256(read(start, end - start)).hexdigest())
    table = rip(0x273EC46, b"\x48\x8d\x0d")
    assert table == 0x5F46AC
    for index, target in enumerate((V2, V3), 1):
        arm = table + struct.unpack("<i", read(table + 4 * index, 4))[0]
        call = x.decode(read, arm + 8)
        assert call.op == "call" and call.target == target
        fmt = image.relative()[rip(target + 0x42, b"\x48\x8d\x15") + 24]
        literal = rip(fmt + 11, b"\x48\x8d\x35")
        assert read(fmt + 18, 5) == b"\xba\x28\0\0\0"
        name = read(literal, 40)
        assert name == b"struct variant NodeInfoRequest::WebData" + str(index + 1).encode()
        print("slot", index, hex(arm), hex(call.target), hex(fmt), name)
    assert image.relative()[HEX] == 0x2EABCE0


def observe(image, entry, value, *, key=b"user", patches=None):
    """Interpret the actual visitor with a synthetic zero- or one-entry Content map."""
    vm = x.Machine(image, patches)
    mem = vm.memory
    mem.reset(0x500)
    out, content, pairs, name, text = (x.HEAP_BASE + n * 256 for n in range(5))
    count = int(value is not None)
    mem.put_bytes(content, struct.pack("<B7xQQQ", 21, count, pairs, count))
    if count:
        tag = 13 if isinstance(value, bytes) else value
        mem.put_bytes(pairs, struct.pack("<B7xQQ8xB31x", 13, name, len(key), tag))
        mem.put_bytes(name, key)
        if tag == 13:
            mem.put_bytes(pairs + 40, struct.pack("<QQ", text, len(value)))
            mem.put_bytes(text, value)

    def missing(machine):
        template = machine.regs[x.RDI]
        field = mem.read(machine.regs[x.RSI], 8)
        assert mem.bytes_at(template, 16) == b"\x0fmissing field `"
        assert mem.read(field + 8, 8) == 4
        assert mem.bytes_at(mem.read(field, 8), 4) == b"user"
        machine.regs[x.RAX] = MISSING

    def error(marker):
        def mark(machine):
            machine.regs[x.RAX] = marker
        return mark

    vm.real = set(CALLEES)
    for slot in (HEX, BAD_TYPE):
        mem.statics[slot] = image.relative()[slot]
    vm.slots[image.relative()[BAD_TYPE]] = error(TYPE)
    vm.calls = {
        0x21D8EB0: lambda _: None,  # drop Content
        0x2823920: lambda _: None,  # drop map iterator
        0x2E31FB0: missing,
        0x2CF1300: error(LENGTH),
        0x2E31DA0: error(DIGIT),
    }
    assert vm.run(entry, {x.RDI: out, x.RSI: content}) == out
    tag = mem.read(out, 8)
    if tag == ERROR:
        result = mem.read(out + 8, 8)
        assert result in (MISSING, TYPE, LENGTH, DIGIT)
    elif entry == V2:
        assert tag == 1 << 63 and mem.read(out + 8, 1) in (0, 1)
        result = mem.bytes_at(out + 9, 20) if mem.read(out + 8, 1) else None
    else:
        assert tag == (1 << 63) + 1
        result = mem.bytes_at(out + 8, 20)
    return result, tag, vm


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    image = x.load_image(expected=DIGEST)
    print("Linux x86-64 #115", DIGEST)
    identify(image)
    address = bytes(range(20))
    cases = [
        (None, None, MISSING),  # empty map
        (16, None, TYPE),       # Content::None
        (18, None, TYPE),       # Content::Unit
        (0, TYPE, TYPE),        # Content::Bool(false)
        (b"0x1234", LENGTH, LENGTH),
        (b"0x" + address.hex().encode(), address, address),
    ]
    for entry in (V2, V3):
        for value, v2, v3 in cases:
            result, tag, vm = observe(image, entry, value)
            assert result == (v2 if entry == V2 else v3)
            assert (0x200A240 in vm.seen) == (entry == V2 and value is not None)
            assert (0x21224D0 in vm.seen) == (value is not None and
                                               (entry == V3 or value not in (16, 18)))
            print(hex(entry), repr(value), hex(tag), repr(result), "steps", vm.steps)
        other, _, _ = observe(image, entry, 0, key=b"User")
        assert other == (None if entry == V2 else MISSING)
        print(hex(entry), "different key", repr(other))
    for va, value, changed in ((0x1FD14C7, 0, None), (0x200A259, 18, TYPE)):
        byte = image.blob[image.offset(va)]
        result, _, vm = observe(image, V2, value, patches={va: byte ^ 1})
        assert result == changed and result != observe(image, V2, value)[0]
        print("changed outcome after one-bit mutation", hex(va), repr(result))
