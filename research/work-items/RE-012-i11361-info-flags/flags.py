"""RE-012 #11361 and #3921. Offline Content-map replay of #115 request flags. MIT."""

from hashlib import sha256
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-012-i11361-info-dex-defaults"))
import dex

x, v = dex.x, dex.v
MALLOC, FREE, BCMP = 0x64DF480, 0x64DF4A0, 0x64DF9F8
CALLEES = (0x2120F20, 0x1FEFA20, 0x1FD6D40, 0x21DC0D0, 0x21DF6E0, 0x21E21B0,
           0x282A5E0, 0x230CE30, 0x1FD1CD0, 0x1FBA100, 0x21D3670, 0x2009C20, 0x211EB80)
HEIGHT, USERS, TRIGGERS, DETAILS = (b"includeHeightInOutput", b"includeUsers",
                                     b"includeTriggerOrders", b"includeL4Details")
ABSENT = object()


def replay(image, entry, fields, patches=None):
    vm = x.Machine(image, patches)
    vm.real = set(v.CALLEES) | set(dex.CALLEES) | set(CALLEES)
    mem = vm.memory
    mem.reset(0x2000)
    out = x.HEAP_BASE
    allocated = []
    error = []

    def allocate(machine):
        size = machine.regs[x.RDI]
        assert not allocated and 0 < size <= 512 and size % 64 == 0
        allocated.append(size)
        machine.regs[x.RAX] = out + 0x1400

    def compare(machine):
        left, right, size = [machine.regs[i] for i in (x.RDI, x.RSI, x.RDX)]
        machine.regs[x.RAX] = int(mem.bytes_at(left, size) != mem.bytes_at(right, size))

    def field_error(machine):
        template = machine.regs[x.RDI]
        text = mem.bytes_at(template + 1, mem.read(template, 1))
        category = {b"missing field `": "missing", b"duplicate field `": "duplicate"}[text]
        ref = mem.read(machine.regs[x.RSI], 8)
        key = mem.bytes_at(mem.read(ref, 8), mem.read(ref + 8, 8))
        error.append((category, key))
        machine.regs[x.RAX] = v.MISSING

    def bad_type(machine):
        error.append("type")
        machine.regs[x.RAX] = v.TYPE

    for slot in (MALLOC, FREE, v.HEX, v.BAD_TYPE):
        mem.statics[slot] = image.relative()[slot]
    mem.statics[BCMP] = 0x70002001
    vm.slots = {0x70002001: compare, image.relative()[MALLOC]: allocate,
                image.relative()[FREE]: lambda _: None, image.relative()[v.BAD_TYPE]: bad_type}
    vm.calls = {0x21D8EB0: lambda _: None, 0x2823920: lambda _: None, 0x2E31FB0: field_error}

    def make_map(items, ptr):
        for index, (key, value) in enumerate(items):
            block = ptr + 0x200 + index * 256
            mem.put_bytes(ptr + 64 * index, dex.field(mem, block, key))
            if isinstance(value, list):
                item = make_map(value, ptr + 0x900)
            else:
                item = dex.field(mem, block + 128, value, key in (b"outPath", b"coin"))
            mem.put_bytes(ptr + 64 * index + 32, item)
        return struct.pack("<B7xQQQ", 21, len(items), ptr, len(items))

    mem.put_bytes(out + 0x100, make_map(fields, out + 0x200))
    assert vm.run(entry, {x.RDI: out, x.RSI: out + 0x100}) == out
    tag = mem.read(out, 8)
    if error:
        assert len(error) == 1 and tag == v.ERROR
        assert mem.read(out + 8, 8) == (v.TYPE if error[0] == "type" else v.MISSING)
        result = error[0]
    elif entry == 0x1FB58F0:
        assert tag == 1 and mem.read(out + 16, 8) == 1
        assert mem.bytes_at(mem.read(out + 8, 8), 1) == b"x"
        assert 0x1FD6D40 in vm.seen
        height = mem.read(out + 56, 1)
        variant = mem.read(out + 24, 8)
        if variant == (1 << 63) + 1:
            assert 0x1FD1CD0 in vm.seen
            result = ("referrerStates", height)
        else:
            assert 0x1FBA100 in vm.seen
            coin = None if variant == 1 << 63 else mem.bytes_at(mem.read(out + 32, 8), mem.read(out + 40, 8))
            result = ("l4Snapshots", height, *mem.bytes_at(out + 48, 3), coin)
    else:
        assert tag != v.ERROR
        result = (tag, mem.read(out + (16 if entry in (0x1FB7530, 0x1FC5470) else 8), 1))
    print(hex(entry), repr(fields), "=>", repr(result), "steps", vm.steps)
    return result


def snapshot(nested, height=True):
    flags = [] if height is ABSENT else [(HEIGHT, height)]
    return flags + [(b"request", nested), (b"outPath", b"x")]


def check(image):
    symbol, = [sym for addr, kind, _, sym in image.relocations() if addr == BCMP and kind == 6]
    offset = image.named[".dynsym"]["offset"] + 24 * symbol
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, offset)[0]
    assert image.blob[name:name + 5] == b"bcmp\0"
    print("RELATIVE", *(f"{slot:#x}->{image.relative()[slot]:#x}" for slot in (MALLOC, FREE, v.BAD_TYPE)))
    for callee in CALLEES:
        _, end = image.exact_fde(callee)
        pos = image.offset(callee)
        print("FDE", hex(callee), hex(end), sha256(image.blob[pos:pos + end - callee]).hexdigest())
    for slot, key, sibling in (
        (4, b"includeDebugDetails", []),
        (8, b"ignorePortfolioMargin", [(b"user", b"0x" + b"12" * 20)]),
        (48, b"only_use_db", [(b"outcome", 1)]),
        (49, b"only_use_db", [(b"question", 1)]),
    ):
        entry = dex.request(image, slot)
        tag = (1 << 63) + slot - 1
        for value, expected in ((ABSENT, (tag, 0)), (False, (tag, 0)), (True, (tag, 1)),
                                (None, "type"), (1, "type")):
            fields = [] if value is ABSENT else [(key, value)]
            assert replay(image, entry, fields + sibling) == expected
        for first, second in ((True, False), (False, True), (True, True)):
            assert replay(image, entry, [(key, first), (key, second)] + sibling) == ("duplicate", key)
    root = dex.request(image, 0)
    assert root == 0x1FB58F0
    ref = [(b"type", b"referrerStates")]
    l4 = [(b"type", b"l4Snapshots"), (USERS, True), (TRIGGERS, False)]
    for value, expected in ((ABSENT, ("missing", HEIGHT)), (False, ("referrerStates", 0)),
                            (True, ("referrerStates", 1)), (None, "type"), (1, "type")):
        assert replay(image, root, snapshot(ref, value)) == expected
    for key, test in ((USERS, 0x1FBA745), (TRIGGERS, 0x1FBA8DA), (DETAILS, 0x1FBA878)):
        rest = [item for item in l4 if item[0] != key]
        for value in (ABSENT, True, False, None, 1):
            fields = rest + ([] if value is ABSENT else [(key, value)])
            if value is ABSENT and key != DETAILS:
                expected = ("missing", key)
            elif value is None or type(value) is int:
                expected = "type"
            else:
                flags = dict(fields)
                expected = ("l4Snapshots", 1, flags[USERS], flags[TRIGGERS], flags.get(DETAILS, False), None)
            assert replay(image, root, snapshot(fields)) == expected
        duplicate = rest + [(key, True), (key, False)]
        assert replay(image, root, snapshot(duplicate)) == ("duplicate", key)
        at = test + 2
        if image.blob[image.offset(at)] == 0x0F:
            at += 1
        original = image.blob[image.offset(at)]
        assert original in (0x75, 0x85)
        print("one-bit mutation", hex(at), hex(original), "->", hex(original ^ 1))
        assert replay(image, root, snapshot(rest + [(key, True)]), {at: original ^ 1}) == "type"
    for coin in (None, b"BTC", False):
        expected = "type" if coin is False else ("l4Snapshots", 1, 1, 0, 0, coin)
        assert replay(image, root, snapshot(l4 + [(b"coin", coin)])) == expected
    assert replay(image, root, snapshot(l4 + [(b"coin", None)] * 2)) == ("duplicate", b"coin")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    print("Linux x86-64 #115", v.DIGEST)
    check(x.load_image(expected=v.DIGEST))
