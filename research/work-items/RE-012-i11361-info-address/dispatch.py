"""RE-012 #11361 and #3921. Read the #115 InfoRequest address visitors offline. MIT."""

from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-012-i11361-web-data-user"))
import verify as v

x = v.x
OPTIONAL = 0x200A240
REQUIRED = 0x21224D0
FREE = 0x64DF4A0
SLOTS = (1, 2, 7, 8, 9, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 25, 26,
         27, 28, 29, 30, 37, 39, 42, 50, 54)
BARE = b"AbCd" + b"00" * 18
ADDRESS = bytes.fromhex("abcd") + bytes(18)
STRINGS = (
    (b"0x" + BARE, ADDRESS),
    (BARE, ADDRESS),
    (b"0xA\tB\nC\rD E" + b" " * 31, ADDRESS),
    (b"0X" + BARE, v.LENGTH),
    (b"0" + BARE, v.LENGTH),
    (b"G" + BARE[1:], v.DIGIT),
)


def visitors(image):
    def read(at, size):
        offset = image.offset(at)
        return image.blob[offset:offset + size]

    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    table = 0x5F46AC
    assert read(0x273EC46, 16).hex() == "488d0d5f5aebfd486304814801c8ffe0"
    direct = {}
    for index in range(55):
        name_slot = 0x643A9E0 + 16 * index
        size, = struct.unpack("<Q", read(name_slot + 8, 8))
        name = read(image.relative()[name_slot], size).decode()
        delta, = struct.unpack("<i", read(table + 4 * index, 4))
        arm = table + delta
        if read(arm, 9).hex() != "488d7424284889dfe8":
            print("other arm", index, name, hex(arm))
            continue
        call = x.decode(read, arm + 8)
        assert call.op == "call"
        entry, end = image.exact_fde(call.target)
        code = read(entry, end - entry)
        ins = list(dis.disasm(code, entry))
        assert sum(i.size for i in ins) == len(code)
        calls = {i.address: i.operands[0].imm for i in ins
                 if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
                 and i.operands[0].imm in (REQUIRED, OPTIONAL)}
        print(index, name, hex(arm), hex(entry), hex(end), sha256(code).hexdigest(),
              *[f"{pc:#x}->{target:#x}" for pc, target in calls.items()])
        if calls:
            direct[index] = name, entry, calls
    assert tuple(direct) == SLOTS
    return direct


class Converted(Exception):
    """Stop immediately after the field return, before checking any sibling fields."""


class FieldReader(x.Machine):
    marker = None

    def step(self, row):
        if self.marker and row.va == self.marker[2]:
            raise Converted
        if self.marker is None and row.op == "call" and row.target in (OPTIONAL, REQUIRED):
            self.marker = row.va, row.target, row.next, self.regs[x.RDI]
        if row.va == 0x26FA2A0:
            descriptor = self.regs[x.RDI]
            assert self.memory.read(descriptor, 8) == 0
            assert self.memory.read(descriptor + 16, 8) == 20
            assert self.memory.bytes_at(self.memory.read(descriptor + 8, 8), 20) == bytes(20)
        return super().step(row)


def convert(image, entry, field, value, *, owned=False, patches=None):
    vm = FieldReader(image, patches)
    mem = vm.memory
    mem.reset(0x500)
    out, content, pair, name, data = (x.HEAP_BASE + n * 256 for n in range(5))
    mem.put_bytes(content, struct.pack("<B7xQQQ", 21, 1, pair, 1))
    mem.put_bytes(pair, struct.pack("<B7xQQ8x", 13, name, len(field)))
    mem.put_bytes(name, field)
    if isinstance(value, bytes):
        mem.put_bytes(data, value)
        if owned:
            item = struct.pack("<B7xQQQ", 12, len(value), data, len(value))
        else:
            item = struct.pack("<B7xQQ8x", 13, data, len(value))
    else:
        item = struct.pack("<B31x", value)
    mem.put_bytes(pair + 32, item)

    def release(machine):
        assert machine.regs[x.RDI] == data and machine.regs[x.RSI] == len(value)

    def mark(result):
        def error(machine):
            machine.regs[x.RAX] = result
        return error

    vm.real = set(v.CALLEES)
    for slot in (v.HEX, v.BAD_TYPE, FREE):
        mem.statics[slot] = image.relative()[slot]
    vm.slots[image.relative()[v.BAD_TYPE]] = mark(v.TYPE)
    vm.slots[image.relative()[FREE]] = release
    vm.calls = {
        0x21D8EB0: lambda _: None,
        0x2823920: lambda _: None,
        0x2CF1300: mark(v.LENGTH),
        0x2E31DA0: mark(v.DIGIT),
    }
    try:
        vm.run(entry, {x.RDI: out, x.RSI: content})
    except Converted:
        pc, target, _, addr = vm.marker
    else:
        raise AssertionError(f"no field return for {entry:#x} {field}")
    assert vm.regs[x.RAX] == addr and mem.read(addr, 1) in (0, 1)
    if mem.read(addr, 1):
        result = mem.read(addr + 8, 8)
        assert result in (v.LENGTH, v.DIGIT, v.TYPE)
    elif target == OPTIONAL:
        assert mem.read(addr + 1, 1) in (0, 1)
        result = mem.bytes_at(addr + 2, 20) if mem.read(addr + 1, 1) else None
    else:
        result = mem.bytes_at(addr + 1, 20)
    if isinstance(value, bytes):
        assert {0x21224D0, 0x2122E30, 0x1FEE910, 0x26FA2A0} <= vm.seen
        assert (0x1FEE961 if owned else 0x1FEEA1A) in vm.seen
        assert (0x2EABCE0 in vm.seen) == (result != v.LENGTH)
    return pc, target, result


def check(image):
    v.identify(image)
    mappings = visitors(image)
    assert image.blob[image.offset(0x26FA317)] == 0x75
    for index, (name, entry, calls) in mappings.items():
        keys = {14: [b"leader"], 28: [b"user", b"builder"]}.get(index, [b"user"])
        target = OPTIONAL if index in (1, 14) else REQUIRED
        assert len(calls) == len(keys) * 2 and set(calls.values()) == {target}
        seen = set()
        for key in keys:
            pc = None
            results = []
            for value, expected in STRINGS:
                for owned in (False, True):
                    site, helper, result = convert(image, entry, key, value, owned=owned)
                    if pc is None:
                        pc = site
                    assert (site, helper, result) == (pc, target, expected)
                    results.append(result.hex() if isinstance(result, bytes) else str(result))
            assert calls[pc] == target and pc not in seen
            seen.add(pc)
            for tag in (0, 18):
                expected = None if tag == 18 and target == OPTIONAL else v.TYPE
                obs = convert(image, entry, key, tag)
                assert obs == (pc, target, expected)
                results.append(str(obs[-1]))
            changed = convert(image, entry, key, BARE, patches={0x26FA317: 0x74})
            assert changed == (pc, target, v.LENGTH)
            print(name, key.decode(), hex(pc), hex(target), *results, "mutated", changed[-1])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    print("Linux x86-64 #115", v.DIGEST, "Capstone", cs.__version__)
    check(x.load_image(expected=v.DIGEST))
