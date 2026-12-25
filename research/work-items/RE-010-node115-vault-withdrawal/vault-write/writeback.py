"""#115 owned and borrowed Vault writers with full readback in both modes."""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vault-relationship"))
sys.path.insert(0, str(ROOT / "follower-map"))
from relationship import Relation, check, fields, packed, parent, p, relation, text, user, x  # noqa: E402
from followers import encode  # noqa: E402

OWNED, BORROWED, ARRAY = 0x28B9990, 0x4D7EE30, 0x57CEBA0
VEC, FORMAT, RESULT, DATA = (x.HEAP_BASE + i for i in (0x80000, 0x80100, 0x80200, 0x90000))
SUCCESS = (1 << 63) + 4


class Writers(Relation):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.step_limit = 4_000_000

    def allocate(self, m):
        self.next_address = max(self.next_address, x.HEAP_BASE + 0x30000)
        size = m.regs[x.RDI]
        m.regs[x.RAX] = self.next_address
        self.sizes[self.next_address] = size
        self.next_address += (size + 15) & ~15
        check(0 < size <= 0x20000 and self.next_address < VEC, "allocation")

    def prepare(self, named):
        mem = self.memory
        options = bytes([0, 4, 0, int(named), 0])
        mem.write(VEC, 8, 0x30000)
        mem.write(VEC + 8, 8, DATA)
        mem.write(VEC + 16, 8, 3)
        mem.put_bytes(VEC + 24, options)
        mem.write(FORMAT, 8, VEC)
        mem.put_bytes(FORMAT + 8, options)
        mem.put_bytes(RESULT, bytes([0xA5]) * 32)
        mem.put_bytes(DATA, b"xyz" + bytes([0xA5]) * 0x30000)
        self.seen.clear()

    def output(self, tag):
        mem = self.memory
        check(mem.read(RESULT, 8) == tag, "result tag")
        end = mem.read(VEC + 16, 8)
        check(3 < end < 0x30000 and mem.bytes_at(DATA, 3) == b"xyz", "append")
        check(mem.read(DATA + end, 1) == 0xA5, "suffix")
        return mem.bytes_at(DATA + 3, end - 3)

    def emit(self, named, borrowed):
        self.prepare(named)
        self.run(BORROWED if borrowed else OWNED,
                 {x.RDI: RESULT, x.RSI: p.OUT, x.RDX: FORMAT if borrowed else VEC})
        check((0x4D7F0BA if borrowed else 0x28B9C41) in self.seen, "relationship call")
        return self.output(SUCCESS)

    def array_header(self, count):
        self.prepare(True)
        self.run(ARRAY, {x.RDI: RESULT, x.RSI: FORMAT, x.RDX: count})
        return self.output(2)


def amounts():
    values = (0, 127, 128, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63 - 1,
              -1, -32, -33, -128, -129, -32768, -32769, -(2**31), -(2**31) - 1, -(2**63))
    parts = []
    for i, net in enumerate(values):
        basis = values[i] if i < 10 else 2**64 - 1
        fraction = (0x3FD0000000000000, 0x8000000000000000, 0x7FF0123456789ABC)[i % 3]
        ownership = b"\x92\xcb" + fraction.to_bytes(8, "big") + b"\xcf" + basis.to_bytes(8, "big")
        parts.append(user(len(values) - i) + b"\x94" + ownership + b"\xd3" + net.to_bytes(
            8, "big", signed=True) + text("2000-02-29T10:20:30") + text("2020-02-29T03:02:01.010"))
    return b"\xde" + len(values).to_bytes(2, "big") + b"".join(parts)


def inputs():
    for label, args in (
        ("normal", {}), ("child", {"relationship": relation(text("child"))}),
        ("empty-parent", {"relationship": relation(text("parent"), parent(b"\x90"))}),
        ("parent", {"relationship": relation(text("parent"), parent(
            b"\x93" + user(0xFEDCBA) + user(0xABCDEF) + user(0xFEDCBA)), True)}),
        ("flags", {"s": b"\x01", "allow_deposits": b"\xc2", "is_closed": b"\xc3",
                   "always_close_on_withdraw": b"\xc3", "vault_user": user(0xFEDCBA)}),
        ("numeric", {"leader_commission": b"\xcb\xff\xf8" + bytes.fromhex("abcdef123456"),
                     "lockup_duration": b"\xca\x80\x00\x00\x00"}),
        ("strings31", {"name": text("a" * 31), "description": text("b" * 32)}),
        ("strings255", {"name": text("a" * 255), "description": b"\xda\x01\x00" + b"b" * 256}),
        ("amounts", {"user_states": amounts()}),
    ):
        yield label, packed({**fields(), **args}, True)
    for value in ("1970-01-01T00:00:00.120", "2000-02-29T11:59:59.123400000",
                  "2000-02-29T11:59:59.000000001", "2016-12-31T23:59:60.5",
                  "-262143-01-01T00:00:00", "0000-01-01T00:00:00",
                  "+10000-01-01T00:00:00", "+262142-12-31T23:59:59.999999999"):
        yield "date-" + value, packed({**fields(), "create_time": text(value)}, True)
    for n in (15, 16, 65):
        yield f"followers-{n}", encode(list(range(n, 0, -1)), False)


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "target")
    print("target", digest, file=sys.stderr)
    for va in (p.VAULT, OWNED, BORROWED, ARRAY, 0x293C870, 0x4E0CBF0, 0x2940610, 0x4E0DE30):
        start, end = image.exact_fde(va)
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + end - start]).hexdigest()
        print(f"{start:#x}..{end:#x} {digest}", file=sys.stderr)

    machine = Writers(image)
    # Distinguish an explicit record-mode probe from the named checkpoint caller.
    for va, target in ((0x221657B, OWNED), (0x4E4B8DE, 0x5480950),
                       (0x5480CD0, 0x5673E00), (0x5481C80, 0x5673E00),
                       (0x5673F16, 0x52D78B0), (0x52D7C6A, BORROWED)):
        row = x.decode(machine.read_code, va)
        check(row.op == "call" and row.target == target, "direct call", hex(va))
        print(f"{va:#x} -> {target:#x}", file=sys.stderr)
    options = machine.read_code(0x4E4B8C1, 13)
    check(options.hex() == "c744240800040001c644240c00", "snapshot options")
    print("snapshot options", (options[4:8] + options[12:]).hex(), file=sys.stderr)
    print("case\tinput\tnamed\tpositional\treadback")
    originals = {}
    for label, data in inputs():
        status = machine.decode(data)
        check(status.startswith("ok:"), "input", label, status)
        named, positional = [machine.emit(mode, False) for mode in (True, False)]
        check(named == machine.emit(True, True), "named mismatch", label)
        check(positional == machine.emit(False, True), "positional mismatch", label)
        check(machine.decode(named) == status, "named readback", label)
        check(machine.emit(True, False) == named, "not stable", label)
        result = machine.decode(positional)
        check(result.startswith(("invalid length 1,", "invalid type: sequence,")), "position", label)
        originals[label] = (data, named)
        print(label, data.hex(), named.hex(), positional.hex(), result, sep="\t")
    print(f"{len(originals)} inputs, both writer bodies, both modes", file=sys.stderr)
    for n, prefix in ((65535, b"\xda\xff\xff"), (65536, b"\xdb\x00\x01\x00\x00")):
        name = b"z" * n
        data = packed({**fields(), "name": b"\xdb" + n.to_bytes(4, "big") + name}, True)
        check(machine.decode(data) == "ok:0", "long name")
        for mode in (False, True):
            raw = machine.emit(mode, False)
            check(raw == machine.emit(mode, True), "name writer disagreement")
            start = 6 if mode else 1
            check(raw[start:start + len(prefix) + n] == prefix + name, "long string")
            print("name", n, mode, prefix.hex(), len(raw), hashlib.sha256(raw).hexdigest(),
                  file=sys.stderr)
    for n in (0, 15, 16, 65535, 65536, 4294967295):
        print("array", n, machine.array_header(n).hex(), file=sys.stderr)
    for va, old, new, label, borrowed in (
        (0x28B99BA, 0x8D, 0x8C, "normal", False),
        (0x28B9BFD, 0x78, 0x70, "normal", False),
        (0x4D7F072, 0x78, 0x70, "normal", True),
        (0x4D7F08C, 0xB5, 0xB6, "normal", True),
    ):
        check(image.blob[image.offset(va)] == old, "mutation", hex(va))
        control = Writers(image, {va: new})
        data, expected = originals[label]
        control.decode(data)
        changed = control.emit(True, borrowed)
        diffs = [i for i, (a, b) in enumerate(zip(expected, changed)) if a != b]
        check(len(expected) == len(changed) and diffs, "ineffective", hex(va))
        print(f"{va:#x} {old:02x}->{new:02x} changed positions {diffs}", file=sys.stderr)


if __name__ == "__main__":
    main()
