"""#115 follower map construction and lookup, interpreted from the same Vault."""
import hashlib
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "locus-vlt"))
from readback_outer import Locus, TREE  # noqa: E402
from readback import check, clock, p, packed, text, user, x  # noqa: E402

BUILD, ROW, EXPIRY = 0x2DA01C0, 0x1949FC0, 0x44ACDC0


def address(i):
    return user((i % 2) << 152 | (i // 2))[2:]


def encode(ids, named):
    def entry(i):
        ownership = packed({"f": bytes([i % 128]), "b": b"\xcd" + (i + 25).to_bytes(2, "big")}, named)
        value = packed({
            "o": ownership, "n": b"\xd1" + (-i).to_bytes(2, "big", signed=True),
            "v": clock("00:00:00.000000007"), "l": clock(f"00:00:00.{1000 + i:09}"),
        }, named)
        return (b"" if named else b"\x92") + b"\xc4\x14" + address(i) + value

    data = p.record((text("lockup_duration") if named else b"") + b"\x14", named)
    check(data.count(b"\x90") == 1, "expected one empty array")
    marker = b"\xde" if named else b"\xdc"
    field = marker + len(ids).to_bytes(2, "big") + b"".join(map(entry, ids))
    return data.replace(b"\x90", field)


class Followers(Locus):
    def step(self, row):
        if row.va == ROW:
            self.rows += 1
        return super().step(row)

    def tree(self, node, height, visited):
        check(node not in visited and 0 <= height <= 3, "bad child")
        visited.add(node)
        count = self.memory.read(node + 0x2F6, 2)
        check(0 < count <= 11, "bad count", count)
        for i in range(count + 1):
            if height:
                child = self.memory.read(node + 0x2F8 + 8 * i, 8)
                yield from self.tree(child, height - 1, visited)
            if i < count:
                yield node + 0x218 + 20 * i, node + 48 * i

    def build(self, data, named, count):
        self.next_address = x.HEAP_BASE + 0x40000
        self.rows = self.read_count = 0
        self.error = None
        mem = self.memory
        mem.reset()
        mem.put_bytes(p.BUF, data)
        mem.put_bytes(p.CURSOR, bytes(48))
        mem.write(p.CURSOR + 16, 8, p.BUF)
        mem.write(p.CURSOR + 24, 8, len(data))
        mem.write(p.CURSOR + 32, 1, 1)
        mem.write(p.CURSOR + 34, 2, 32)
        self.seen.clear()
        self.run(p.VAULT, {x.RDI: p.OUT, x.RSI: p.CURSOR})
        check({0x195D050, 0x27B4939 if named else 0x27E125A, BUILD} <= self.seen, "builder")
        check(self.rows == count and self.read_count == 1, "input count")
        if mem.read(p.OUT, 8) == 3:
            check(self.error == "custom:duplicate key" and mem.read(p.OUT + 8, 1) == 6, "refusal")
            return "duplicate", []
        check(mem.read(p.OUT, 8) == 0 and mem.read(p.CURSOR + 24, 8) == 0, "incomplete")
        cap, ptr, index, length = (mem.read(p.OUT + off, 8) for off in (80, 88, 96, 104))
        check(length == count, "length")
        if cap == TREE:
            kind = f"tree{index}"
            locations = self.tree(ptr, index, set())
        else:
            kind = "deque"
            check(length <= cap, "deque")
            slots = (ptr + 72 * ((index + i) % cap) for i in range(length))
            locations = ((slot, slot + 24) for slot in slots)
        results = []
        for key, value in locations:
            raw = mem.bytes_at(key, 20)
            i = 2 * int.from_bytes(raw[1:], "big") + raw[0]
            check(raw == address(i), "key")
            words = [mem.read(value + offset, 8) for offset in (0, 8, 16)]
            check(words == [x.to_bits(float(i % 128)), i + 25, (-i) % (1 << 64)], "balances")
            clocks = [mem.read(value + offset, 4) for offset in range(24, 48, 4)]
            check(clocks == [0xF6401A, 0, 7, 0xF6401A, 0, 1000 + i], "clocks")
            results.append(i)
        check(len(results) == length, "traversal")
        return kind, results

    def query(self, i, kind, present):
        mem = self.memory
        mem.put_bytes(p.BUF, address(i))
        mem.put_bytes(p.CURSOR, bytes([0xA5]) * 12)
        self.seen.clear()
        self.run(EXPIRY, {x.RDI: p.CURSOR, x.RSI: p.OUT, x.RDX: p.BUF})
        check((0x45578E0 in self.seen) == (kind == "deque"), "lookup form")
        check((0x15ED960 in self.seen) == present, "lookup miss")
        check(mem.read(p.CURSOR, 4) == 0xF6401A, "day")
        return mem.read(p.CURSOR + 4, 4) * 1_000_000_000 + mem.read(p.CURSOR + 8, 4)


def inputs():
    for n in (0, 1, 2, 11, 20, 21, 63, 64, 65, 145):
        yield list(range(n, 0, -1))
    yield [2, 3, 4, 5]  # two pairs with equal low 19 bytes
    yield [2, 4, 6, 8]  # only the final byte differs
    yield [4, 1, 7, 4]
    yield [4, 4]
    yield list(range(1, 65)) + [3]


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "target")
    print("target", digest, file=sys.stderr)
    for va in (p.VAULT, 0x195D050, 0x27B45D0, 0x27E1080, ROW, BUILD,
               0x26C9D50, 0x36FF570, 0x23AFB20, 0x24D6900, EXPIRY, 0x45578E0):
        start, end = image.exact_fde(va)
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + end - start]).hexdigest()
        print(f"{start:#x}..{end:#x} {digest}", file=sys.stderr)
    output = Path(sys.argv[1]) if len(sys.argv) == 2 else None
    if output:
        output.mkdir(exist_ok=True, parents=True)
    counts = Counter()
    machine = Followers(image)
    print("form\tids\tvault_sha256\tresult\torder\tquery_ns")
    for named in (False, True):
        for ids in inputs():
            data = encode(ids, named)
            if output:
                (output / (hashlib.sha256(data).hexdigest() + ".rmp")).write_bytes(data)
            kind, order = machine.build(data, named, len(ids))
            counts[kind] += 1
            counts["rows"] += machine.rows
            check((kind == "duplicate") == (len(set(ids)) != len(ids)), "duplicate")
            hits = []
            if kind != "duplicate":
                check(order == sorted(ids, key=address), "sort")
                for i in [*order, 0, 510]:
                    hit = i in ids
                    value = machine.query(i, kind, hit)
                    hits.append(str(value))
                    counts["hits" if hit else "misses"] += 1
            print("map" if named else "pairs", ",".join(map(str, ids)) or "-",
                  hashlib.sha256(data).hexdigest(), kind, ",".join(map(str, order)) or "-",
                  ",".join(hits) or "-", sep="\t")
    print(dict(counts), file=sys.stderr)
    for va, old, new, ids in (
        (0x2DA0211, 0x48, 0x4C, [4, 4]),
        (0x2DA021F, 0x58, 0x10, [2, 4]),
        (0x2DA0236, 0x75, 0x74, [3, 7]),
        (0x2DA0272, 64, 65, list(range(65, 0, -1))),
    ):
        check(image.blob[image.offset(va)] == old, "control moved", hex(va))
        data = encode(ids, True)
        machine.patches, machine.cache = {}, {}
        base = machine.build(data, True, len(ids))[0]
        machine.patches, machine.cache = {va: new}, {}
        wrong = machine.build(data, True, len(ids))[0]
        check(base != wrong, "ineffective control")
        print(f"{va:#x} {old:02x}->{new:02x} {base} -> {wrong}", file=sys.stderr)


if __name__ == "__main__":
    main()
