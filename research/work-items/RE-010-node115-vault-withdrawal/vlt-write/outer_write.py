"""#115 Locus.vlt field dispatch through both checkpoint writers."""
import hashlib
import sys
from pathlib import Path

WRITERS = Path(__file__).resolve().parents[1] / "vault-write"
sys.path.insert(0, str(WRITERS))
from writeback import BORROWED, FORMAT, RESULT, SUCCESS, Writers, check, p, user, x  # noqa: E402

FIELD, READ, STATE = 0x5673E00, 0x1972980, x.HEAP_BASE + 0xD0000
COMPACT = (0x5480CC3, 0xA18, 0x5480CD5)
EXPANDED = (0x5481C73, 0x1588, 0x5481C85)


class Returned(Exception):
    pass


class Checkpoint(Writers):
    stop = None

    def step(self, row):
        if row.va == self.stop:
            raise Returned()
        if row.va == BORROWED:
            self.vaults += 1
        return super().step(row)

    def read(self, data):
        self.sizes = {}
        self.next_address = x.HEAP_BASE + 0x30000
        self.error = None
        self.stop = None
        mem = self.memory
        mem.reset()
        mem.put_bytes(p.BUF, data)
        mem.put_bytes(p.CURSOR, bytes(48))
        mem.write(p.CURSOR + 16, 8, p.BUF)
        mem.write(p.CURSOR + 24, 8, len(data))
        mem.write(p.CURSOR + 32, 1, 1)
        mem.write(p.CURSOR + 34, 2, 32)
        self.seen.clear()
        self.run(READ, {x.RDI: p.OUT, x.RSI: p.CURSOR})
        if mem.read(p.OUT, 4) == 1:
            return self.refusal()
        check(mem.read(p.OUT, 4) == 0 and mem.read(p.CURSOR + 24, 8) == 0, "incomplete slice")
        return "tree" if mem.read(p.OUT + 8, 8) == 1 << 63 else "deque"

    def field(self, dispatch, named=True):
        self.prepare(named)
        mem = self.memory
        start, offset, self.stop = dispatch
        self.vaults = 0
        mem.copy(STATE + offset, p.OUT + 8, 32)
        mem.put_bytes(STATE + offset + 32, bytes(32))  # empty neighbor for offset control
        try:
            self.run(start, {x.R14: FORMAT, x.R15: STATE})
        except Returned:
            mem.copy(RESULT, self.regs[x.RSP], 32)
        else:
            raise ValueError("field did not return")
        self.stop = None
        check({FIELD, 0x5673F16, 0x52D78B0} <= self.seen, "wrong collector")
        return self.output(SUCCESS)


def assemble(rows, form, spec):
    count = len(spec)
    if count < 16:
        prefix = bytes([(0x80 if form == "map" else 0x90) | count])
    else:
        prefix = (b"\xde" if form == "map" else b"\xdc") + count.to_bytes(2, "big")
    pair = b"" if form == "map" else b"\x92"
    return prefix + b"".join(pair + user(key) + rows[index][0] for key, index in spec)


def cases():
    yield "map", []
    yield "pairs", []
    yield "map", [(7, 1)]
    yield "pairs", [(5, 4), (9, 2), (1, 3), (8, 5)]
    yield "map", [(3, 9), (4, 6), (2, 10)]
    yield "map", [(2, 20), (1, 11)]
    for n in (15, 16, 64, 65):
        yield ("map" if n % 2 else "pairs"), [(k + 10, 1 + k % 5) for k in range(n, 0, -1)]


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "target")
    print("target", digest, file=sys.stderr)
    for va in (READ, 0x5480950, 0x5481900, FIELD, 0x52D78B0, BORROWED):
        start, end = image.exact_fde(va)
        pos = image.offset(start)
        raw = hashlib.sha256(image.blob[pos:pos + end - start]).hexdigest()
        print(f"{start:#x}..{end:#x} {raw}", file=sys.stderr)
    rows = [None]
    for line in (WRITERS / "values.tsv").read_text().splitlines()[1:]:
        row = line.split("\t")
        rows.append(tuple(bytes.fromhex(part) for part in row[1:4]))
    machine = Checkpoint(image)
    machine.step_limit = 12_000_000
    print("input\trecords\tshape\tfield")
    total = 0
    for form, spec in cases():
        encoded = assemble(rows, form, spec)
        shape = machine.read(encoded)
        check(shape in ("deque", "tree"), "source", shape)
        raw = machine.field(COMPACT)
        check(machine.vaults == len(spec), "compact count")
        check(raw == machine.field(EXPANDED) and machine.vaults == len(spec), "expanded mismatch")
        check(raw.startswith(b"\xa3vlt"), "vlt literal")
        pairs = b"".join(b"\x92\xd9\x2a0x" + key.to_bytes(20, "big").hex().encode() + rows[index][1]
                         for key, index in sorted(spec))
        size = 1 if len(spec) < 16 else 3
        check(raw[4 + size:] == pairs, "key/value association")
        check(machine.read(raw[4:]) == shape, "readback")
        check(machine.field(COMPACT) == raw, "second emission")
        total += len(spec)
        parts = ",".join(f"{key}:{index}" for key, index in spec) or "-"
        print(form, parts, shape, raw.hex(), sep="\t")
    print(f"{total} vault rows in each state layout", file=sys.stderr)
    one = assemble(rows, "map", [(7, 1)])
    for dispatch in (COMPACT, EXPANDED):
        start, offset, _ = dispatch
        check(machine.read(one) == "deque", "input")
        normal = machine.field(dispatch)
        positional = machine.field(dispatch, False)
        check(not positional.startswith(b"\xa3vlt"), "forced array")
        refusal = machine.read(positional)
        check(refusal.startswith("invalid length 1,"), "forced-mode refusal", refusal)
        va = start + 3
        old = image.blob[image.offset(va)]
        check(old == offset & 255, "field offset")
        control = Checkpoint(image, {va: old + 32})
        control.read(one)
        empty = control.field(dispatch)
        check(len(normal) > 250 and empty == b"\xa3vlt\x90", "wrong-offset control")
        print(f"{start:#x} forced array {refusal}", file=sys.stderr)
        print(f"{va:#x} {old:02x}->{old + 32:02x} {len(normal)} bytes -> {empty.hex()}", file=sys.stderr)


if __name__ == "__main__":
    main()
