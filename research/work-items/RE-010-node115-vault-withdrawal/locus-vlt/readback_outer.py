"""Interpret Locus.vlt on node #115 up to the field return. Static data only."""
import hashlib
import sys
from pathlib import Path

ROWS = Path(__file__).resolve().parents[1] / "vault-rows"
sys.path.insert(0, str(ROWS))
from readback import Populated, check, p, user, x  # noqa: E402

LOCUS, READER = 0x1AC8460, 0x1972980
FINISH, RETURN = 0x2DA9330, 0x1AC9193
TREE = 1 << 63
INVALID = b"\x81\xaflockup_duration\xff"


class FieldReturn(Exception):
    pass


class Locus(Populated):
    def __init__(self, image):
        super().__init__(image)
        self.step_limit = 3_000_000
        self.memory.statics[0x64DF568] = 0x64DF568
        self.slots[0x64DF568] = p.copy  # memmove, including overlapping ranges

    def allocate(self, m):
        size = m.regs[x.RDI]
        addr = self.next_address
        self.next_address += (size + 15) & ~15
        check(0 < size <= 0x20000 and self.next_address < x.HEAP_BASE + x.HEAP_SIZE, "allocation")
        m.regs[x.RAX] = addr

    def custom(self, m):
        data = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        check(data in (b"duplicate key", b"invalid Duration"), "unexpected refusal", data)
        self.error = "custom:" + data.decode()
        m.memory.write(m.regs[x.RDI], 1, 6)

    def step(self, row):
        if row.va == RETURN:
            raise FieldReturn()
        if row.va == p.VAULT:
            self.read_count += 1
        return super().step(row)

    def tree_rows(self, node, height, seen):
        check(node not in seen and 0 <= height <= 4, "invalid tree")
        seen.add(node)
        count = self.memory.read(node + 0x8CE, 2)
        check(0 < count <= 11, "node count")
        for i in range(count + 1):
            if height:
                child = self.memory.read(node + 0x8D0 + 8 * i, 8)
                yield from self.tree_rows(child, height - 1, seen)
            if i < count:
                yield node + 0x7F0 + 20 * i, node + 8 + 184 * i

    def read_field(self, encoded, named, nrows):
        data = b"\x81\xa3vlt" + encoded
        self.next_address = x.HEAP_BASE + 0x40000
        check(p.BUF + len(data) < self.next_address, "input size")
        mem = self.memory
        mem.reset()
        mem.put_bytes(p.BUF, data)
        mem.put_bytes(p.CURSOR, bytes(48))
        mem.write(p.CURSOR + 16, 8, p.BUF)
        mem.write(p.CURSOR + 24, 8, len(data))
        mem.write(p.CURSOR + 32, 1, 1)
        mem.write(p.CURSOR + 34, 2, 32)
        self.seen.clear()
        self.read_count, self.error = 0, None
        try:
            self.run(LOCUS, {x.RDI: p.OUT, x.RSI: p.CURSOR})
        except FieldReturn:
            out = self.regs[x.RSP] + 0xC70
        else:
            raise ValueError("vlt arm not reached")
        check({0x1AC918E, READER, 0x27B6C90 if named else 0x27DB300} <= self.seen, "wrong path")
        check(mem.read(p.CURSOR + 24, 8) == 0 and self.read_count == nrows, "incomplete field")
        if self.error:
            check(mem.read(out, 4) == 1 and mem.read(out + 8, 1) == 6, "wrong error layout")
            return self.error, []
        check(mem.read(out, 4) == 0 and mem.read(out + 32, 8) == nrows, "wrong result")
        cap, ptr, index = (mem.read(out + offset, 8) for offset in (8, 16, 24))
        if cap == TREE:
            shape = "tree"
            entries = self.tree_rows(ptr, index, set())
        else:
            shape = "deque"
            check(nrows <= cap, "capacity")
            slots = (ptr + 208 * ((index + i) % cap) for i in range(nrows))
            entries = ((slot, slot + 24) for slot in slots)
        result = []
        for key, vault in entries:
            address = int.from_bytes(mem.bytes_at(key, 20), "big")
            check(mem.bytes_at(vault + 0x8C, 20) == user(1)[2:], "inner address")
            check(mem.read(vault + 0x68, 8) == 1, "follower count")
            follower = mem.read(vault + 0x58, 8)
            check(mem.bytes_at(follower, 20) == user(7)[2:], "follower address")
            deposit = tuple(mem.read(follower + offset, 4) for offset in (60, 64, 68))
            result.append((address, mem.read(vault + 0x78, 8), deposit))
        return shape, result


def fixtures():
    rows = [(INVALID, None, None)]
    for line in (ROWS / "records.tsv").read_text().splitlines()[1:]:
        data, bits, _, deposit, _ = line.split("\t")
        rows.append((bytes.fromhex(data), int(bits, 16), tuple(map(int, deposit.split(":")))))
    return rows


def encode(named, specs, rows):
    n = len(specs)
    if n < 16:
        out = bytes([(0x80 if named else 0x90) + n])
    else:
        out = (b"\xde" if named else b"\xdc") + n.to_bytes(2, "big")
    return out + b"".join(
        (b"" if named else b"\x92") + user(key) + rows[index][0] for key, index in specs
    )


def vectors():
    for n in (0, 1, 2, 11, 15, 16, 20, 21, 64, 65, 80):
        yield [(n - i, (i * 7) % 22 + 1) for i in range(n)]
    yield [(2**32 + 1, 3), (1, 8), (2**32 + 2, 13), (2, 18)]
    yield [(1, 1), (1, 2)]
    yield [(3, 4), (1, 8), (3, 15)]
    yield [(3, 4), (3, 8), (1, 0)]


def main():
    image = x.load_image()
    check(p._symbols(image)[0x64df568] == "memmove", "memmove")
    print("target", hashlib.sha256(image.blob).hexdigest(), file=sys.stderr)
    for va in (LOCUS, READER, 0x27B6C90, 0x27DB300, 0x1AFA960, FINISH):
        start, end = image.exact_fde(va)
        off = image.offset(start)
        digest = hashlib.sha256(image.blob[off:off + end - start]).hexdigest()
        print(f"{va:#x}..{end:#x} {digest}", file=sys.stderr)
    rows = fixtures()
    machine = Locus(image)
    print("format\tkey:row\tsha256\tresult\tordered_keys")
    for named in (False, True):
        for specs in vectors():
            encoded = encode(named, specs, rows)
            shape, result = machine.read_field(encoded, named, len(specs))
            unique = {key for key, _ in specs}
            if any(index == 0 for _, index in specs):
                check(shape == "custom:invalid Duration", "error priority")
            elif len(unique) != len(specs):
                check(shape == "custom:duplicate key", "duplicate")
            else:
                expected = [(key, *rows[index][1:]) for key, index in sorted(specs)]
                check(result == expected, "lost key or value")
                check(shape == ("tree" if len(specs) > 64 else "deque"), "unexpected storage")
            inputs = ",".join(f"{key}:{index}" for key, index in specs) or "-"
            output = ",".join(str(row[0]) for row in result) or "-"
            print("map" if named else "pairs", inputs, hashlib.sha256(encoded).hexdigest(),
                  shape, output, sep="\t")
    for va, old, new, keys in (
        (0x2DA9381, 0xd0, 0xd4, [1, 1]),
        (0x2DA9392, 0xe0, 0xd0, [1, 1]),
        (0x2DA93AF, 0x75, 0x74, [1, 2]),
        (0x2DA93F0, 0x40, 0x41, list(range(1, 66))),
    ):
        check(image.blob[image.offset(va)] == old, "control moved")
        encoded = encode(True, [(key, 1) for key in keys], rows)
        machine.patches, machine.cache = {}, {}
        good = machine.read_field(encoded, True, len(keys))[0]
        machine.patches, machine.cache = {va: new}, {}
        bad = machine.read_field(encoded, True, len(keys))[0]
        check(good != bad, "ineffective control", hex(va))
        print(f"{va:#x} {old:02x}->{new:02x} {good} -> {bad}", file=sys.stderr)


if __name__ == "__main__":
    main()
