"""Static #115 readback from complete Vault records through populated follower expiry."""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lockup-wire"))
import replay as p
from replay import x, check


def packed(values, named):
    fields = list(values.items())
    header = (0x80 if named else 0x90) + len(fields)
    return bytes([header]) + b"".join((text(k) if named else b"") + v for k, v in fields)


def text(s):
    data = s.encode()
    return (bytes([0xa0 + len(data)]) if len(data) < 32 else bytes([0xd9, len(data)])) + data


def user(n):
    return b"\xc4\x14" + n.to_bytes(20, "big")


def clock(s):
    return text("1970-01-01T" + s)


def vault(named, user_map, nested, aliases, lockup, deposit, defaults=False):
    row = packed({
        "ownership" if aliases else "o": packed({
            "fraction" if aliases else "f": b"\xcb\x3f\xd0" + bytes(6),
            "basis" if aliases else "b": b"\x04",
        }, nested),
        "net_ledger_change" if aliases else "n": b"\xff",
        "vault_entry_time" if aliases else "v": clock("00:00:00.000000007"),
        "last_deposit_time" if aliases else "l": clock(deposit),
    }, nested)
    fields = {
        "name": text(""), "description": text(""), "create_time": clock("00:00:00"),
        "pool_user" if aliases else "vault_user": user(1), "leader": user(2),
        "user_states": (b"\x81" if user_map else b"\x91\x92") + user(7) + row,
        "leader_commission": b"\x00", "is_closed": b"\xc2",
        "lockup_duration": lockup, "allow_deposits": b"\xc3",
        "relationship": b"\x81\xa4type\xa6normal",
    }
    if defaults and named:
        del fields["allow_deposits"]
    if not defaults:
        fields.update(always_close_on_withdraw=b"\xc2", s=text("D"))
    return packed(fields, named)


class Populated(p.Parent):
    def __init__(self, image, patches=None):
        super().__init__(image)
        self.patches = patches or {}
        self.slots[0x6355830] = self.allocate
        self.slots[0x635DE30] = lambda m: None

    def allocate(self, machine):
        size = machine.regs[x.RDI]
        check(0 < size <= 0x1000, "allocation size", size)
        machine.regs[x.RAX] = self.next_address
        self.next_address += (size + 15) & ~15

    def inspect(self, encoded, named):
        self.next_address = x.HEAP_BASE + 0x5000
        self.memory.reset(0x9000)
        bits = self.record(encoded, named)
        mem = self.memory
        check(mem.read(p.OUT + 0x68, 8) == 1 and mem.read(p.OUT + 0x60, 8) == 0, "single row")
        row = mem.read(p.OUT + 0x58, 8)
        check(mem.bytes_at(row, 20) == user(7)[2:], "wrong key")
        def stamp(address):
            return ":".join(str(mem.read(address + off, 4)) for off in (0, 4, 8))
        clocks = [stamp(row + 24 + offset) for offset in (24, 36)]
        self.seen.clear()
        self.run(0x44ACDC0, {x.RDI: p.CURSOR, x.RSI: p.OUT, x.RDX: row})
        check(0x15ED960 in self.seen and 0x45578E0 in self.seen, "missing follower")
        return bits, *clocks, stamp(p.CURSOR)


def inputs(machine):
    first = machine.write(0x3f50000000000000)
    for named in (False, True):
        for user_map in (False, True):
            for nested in (False, True):
                for aliases in ((False, True) if nested else (False,)):
                    yield named, vault(named, user_map, nested, aliases, first, "00:00:00.000000015")
        for delay, start in (
            (machine.write(0x3f68000000000000), "23:59:59.999999999"),
            (b"\x14", "23:59:40.000000123"),
            (b"\xca\x3f\x00\x00\x00", "23:59:59.999999999"),
            (machine.write(0x43f0000000000000), "12:34:56.789"),
            (machine.write(0x7fefffffffffffff), "12:34:56.789"),
        ):
            yield named, vault(named, False, named, False, delay, start, defaults=True)


class Refusal(Exception):
    pass


class MissingOrDuplicate(Populated):
    def step(self, row):
        if row.va == 0x1AEF589:
            key = self.memory.read(self.regs[x.RDX], 8)
            check(self.regs[x.RSI] == 0x43351a, "duplicate format")
            check(self.memory.read(key, 8) == 0x5c8793 and self.memory.read(key + 8, 8) == 15, "duplicate key")
            raise Refusal("duplicate")
        if row.va == 0x1AEE094:
            check(self.regs[x.RSI] == 0x5c8793 and self.regs[x.RDX] == 15, "missing key")
            raise Refusal("missing")
        return super().step(row)


def main():
    image = x.load_image()
    print("target", hashlib.sha256(image.blob).hexdigest(), file=sys.stderr)
    check(image.relative()[0x64df480] == 0x6355830, "allocator relocation")
    for start in (p.VAULT, 0x195d050, 0x27e1080, 0x27b45d0, 0x1949fc0, 0x1c46fa0, 0x44acdc0):
        a, end = image.exact_fde(start)
        pos = image.offset(a)
        digest = hashlib.sha256(image.blob[pos:pos + end - a]).hexdigest()
        print(f"{a:#x}..{end:#x} {digest}", file=sys.stderr)
    machine = Populated(image)
    print("vault\tlockup_bits\tentry\tdeposit\texpiry")
    pairs = list(inputs(machine))
    for named, data in pairs:
        result = machine.inspect(data, named)
        print(data.hex(), *result, sep="\t")
    print(f"{len(pairs)} populated vaults", file=sys.stderr)
    check(machine.memory.bytes_at(0x5c8793, 15) == b"lockup_duration", "literal")
    check(machine.record(b"\x81\xaflockup_duration\xff", True) == "custom:invalid Duration", "invalid")
    named_row = next(data for named, data in pairs if named)
    absent = b"\x8c" + named_row[1:].replace(machine.write(0x3f50000000000000, True), b"")
    duplicate = b"\x82\xaflockup_duration\x14\xaflockup_duration\x00"
    for expected, encoded in (("missing", absent), ("duplicate", duplicate)):
        checker = MissingOrDuplicate(image)
        checker.next_address = x.HEAP_BASE + 0x5000
        try:
            checker.record(encoded, True)
        except Refusal as refusal:
            check(str(refusal) == expected, "wrong refusal")
            print(expected, "lockup_duration", file=sys.stderr)
        else:
            raise ValueError("expected refusal")
    named, data = pairs[0]
    baseline = machine.inspect(data, named)[-1]
    for va, old, new in ((0x44acf04, 0x2c, 0x20), (0x44acf17, 0x78, 0x70)):
        check(image.blob[image.offset(va)] == old, "control moved")
        wrong = Populated(image, {va: new}).inspect(data, named)[-1]
        check(wrong != baseline, "ineffective mutation")
        print(f"{va:#x} {old:02x}->{new:02x} {baseline} -> {wrong}", file=sys.stderr)


if __name__ == "__main__":
    main()
