# SPDX-License-Identifier: MIT
"""Replay copies of nested margin tables through both levels of storage."""

from collections import Counter
import importlib.util
from pathlib import Path
import struct
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "cls_owner", HERE.parent / "RE-001-i11362-clearinghouse-clone/verify.py"
)
owner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owner)
mp, x, check, sha = owner.o.mp, owner.x, owner.check, owner.sha
TREE = 1 << 63
OUTER, INNER = (0x582D300, 0x520E5F0), (0x5838020, 0x5221270)
SIZES = (1, 64, 65)


def tier_count(outer, i):
    if i == 0:
        return outer
    if i == 11:
        return 65
    return 2 if i in (7, 16, 31, 64) else 1


def bound(i):
    return i * i + 7 * i


def fixture():
    _, _, base, _ = owner.make()
    full = mp.load(base)
    locus = full["exchange"]["locus"]
    original, = locus["cls"]
    rows = []
    for count in SIZES:
        row = mp.load(mp.dump(original))
        tables = []
        for j in range(count):
            tiers = []
            for i in range(tier_count(count, j)):
                tiers.append(mp.Map([("lower_bound", bound(i)), ("max_leverage", 16 - i % 12),
                                     ("maintenance_deduction", 300 + j * 5 + i)]))
            tables.append([j + 1, mp.Map([("description", f"entry-{j}"), ("margin_tiers", tiers),
                                          ("collateral_token", 800 + j)])])
        row["meta"].put("marginTableIdToMarginTable", tables)
        rows.append(row)
    locus.put("cls", rows)
    return mp.dump(full)


class Trace(owner.o.live.Live):
    def step(self, ins):
        if ins.va in OUTER + INNER or ins.va in (0x50F4B70, 0x561A3E0):
            pc = self.q(self.regs[x.RSP]) - 5
            self.ops[ins.va] += 1
            self.routes[pc, ins.va] += 1
        return super().step(ins)


def rotate(world, header, stride, head):
    # Move entire synthetic elements, changing only the physical ring head.
    count, address, old, length = struct.unpack("<4Q", world.b(header, 32))
    check(count == length == 64 and old == 0 and world.live[address] == stride * count, "initial ring")
    cut = stride * (length - head)
    raw = world.b(address, stride * length)
    world.memory.put_bytes(address, raw[cut:] + raw[:cut])
    world.words(header + 16, head)


class Contents:
    def __init__(self, world, live, wrapped):
        self.world = world
        self.live = live
        self.claimed = set()
        self.wrapped = wrapped

    def require_owner(self, ptr, length):
        check(ptr not in self.claimed and self.live.get(ptr) == length, "storage owner")
        self.claimed.add(ptr)

    def iterate(self, header, count, table):
        w = self.world
        tag, ptr, pos, length = struct.unpack("<4Q", w.b(header, 32))
        check(length == count, "length")
        width = 72 if table else 40
        if count <= 64:
            head = (51 if table else 39) if self.wrapped and count == 64 else 0
            check(tag == length and pos == head, "ring head")
            self.require_owner(ptr, width * count)
            for i in range(count):
                cell = ptr + ((pos + i) % count) * width
                yield w.u(cell, 4 if table else 8), cell + 8
            return
        check(tag == TREE and pos == 1, "tree tag and height")
        yield from self.node(ptr, table, 1, 0, 0)

    def node(self, root, table, height, parent, slot):
        w = self.world
        stride, key_width, edge = (64, 4, 760) if table else (32, 8, 456)
        self.require_owner(root, edge + 96 * height)
        check(w.q(root + 11 * stride) == parent, "parent link")
        link = root + 11 * stride + 8 + 11 * key_width
        if parent:
            check(w.u(link, 2) == slot, "child index")
        n = w.u(link + 2, 2)
        check(1 <= n <= 11, "node count")
        first_key = root + 11 * stride + 8
        for i in range(n + 1):
            if height:
                yield from self.node(w.q(root + edge + i * 8), table, 0, root, i)
            if i < n:
                yield w.u(first_key + key_width * i, key_width), root + stride * i

    def inspect(self, base):
        w = self.world
        encoded = bytearray()
        descriptions, data = [], []
        for k, count in enumerate(SIZES):
            row = base + k * owner.STRIDE
            tables = list(self.iterate(row + 48, count, True))
            check(len(tables) == count, "tables")
            for i, (key, table) in enumerate(tables):
                check(key == i + 1 and w.q(table + 56) == 800 + i, "table key and metadata")
                expected = f"entry-{i}".encode()
                cap, ptr, length = struct.unpack("<3Q", w.b(table, 24))
                check(cap == length == len(expected), "name length")
                self.require_owner(ptr, length)
                check(w.b(ptr, length) == expected, "name")
                if i == 0:
                    descriptions.append(table)
                n = tier_count(count, i)
                encoded.extend(struct.pack("<IIQI", count, key, w.q(table + 56), length))
                encoded.extend(w.b(ptr, length))
                encoded.extend(struct.pack("<I", n))
                tiers = list(self.iterate(table + 24, n, False))
                check(len(tiers) == n, "tier count")
                for j, (lower, value) in enumerate(tiers):
                    check(lower == bound(j), "lower bound")
                    check(w.q(value) == int(j + 1 < n), "successor tag")
                    encoded.extend(struct.pack("<QB", lower, w.q(value)))
                    if j + 1 < n:
                        encoded.extend(w.b(value + 8, 8))
                        check(w.q(value + 8) == bound(j + 1), "successor")
                        data.append(value)
                    check(w.q(value + 16) == 300 + i * 5 + j and w.u(value + 24, 1) == 16 - j % 12,
                          "deduction and leverage")
                    encoded.extend(w.b(value + 16, 9))
        return descriptions, data, bytes(encoded)

def reject(world, base, live, name, ptr, new):
    old = world.q(ptr)
    try:
        world.words(ptr, new)
        try:
            Contents(world, live, False).inspect(base)
        except ValueError as e:
            check(str(e) == name, "wrong control failure")
        else:
            raise ValueError("missed " + name)
    finally:
        world.words(ptr, old)


def replay(image):
    raw = fixture()
    check(sha(raw) == "ee56d4226fcaa203880a21ed0c9e50cca3defcee3c7a2c14caf8bd8f74020192", "fixture hash")
    world = Trace(image, owner.o.live.Loaded(image, raw))
    src = world.S + owner.edges(image)
    first, second = world.zero(24), world.zero(24)
    base = world.q(src + 8)
    # The second clearinghouse has 64 entries at both levels.
    header = base + owner.STRIDE + 48
    rotate(world, world.q(header + 8) + 32, 40, 39)
    rotate(world, header, 72, 51)
    old = dict(world.live)
    hashes = {p: sha(world.b(p, n)) for p, n in old.items()}
    _, _, data = Contents(world, old, True).inspect(base)
    allocations = old.copy()
    for generation, (source, dest) in enumerate(((src, first), (first, second)), 1):
        world.ops = Counter()
        world.routes = Counter()
        blocks = old if generation == 2 else {}
        read = owner.guarded_reader(world.memory.bytes_at, blocks)
        with patch.object(world.memory, "bytes_at", read):
            world.call(owner.CLONE, (dest, source))
        fresh = {p: n for p, n in world.live.items() if p not in allocations}
        allocations.update(fresh)
        base = world.q(dest + 8)
        check(fresh[base] == len(SIZES) * owner.STRIDE and len(fresh) == 396, "new rows")
        result = Contents(world, fresh, False)
        names, nexts, trace = result.inspect(base)
        check(len(result.claimed) == 287 and len(nexts) == 262 and trace == data, "copy content")
        check(world.ops == {OUTER[0]: 2, OUTER[1]: 7, INNER[0]: 127, INNER[1]: 21, 0x561A3E0: 65},
              "recursive call counts")
        for pc, dest_pc, n in (
            (0x5B45F55, OUTER[0], 2), (0x5B45F47, OUTER[1], 1),
            (0x520E747, INNER[1], 1), (0x520E76F, INNER[0], 4),
            (0x520EA5B, INNER[1], 1), (0x520EA96, INNER[0], 59),
            (0x561A44A, INNER[1], 1), (0x561A466, INNER[0], 64),
        ):
            check(world.routes[pc, dest_pc] == n, "nested edge")
        print("generation", generation, "130 tables, 392 tiers, 262 live successors, 287 table allocations")
        # Equal descriptions in distinct physical buffers. Sharing a name
        # can be rejected even though the value would be unchanged.
        reject(world, base, fresh, "storage owner", names[1] + 8, world.q(names[0] + 8))
        reject(world, base, fresh, "successor", nexts[0] + 8, world.q(nexts[0] + 8) + 1)
        reject(world, base, fresh, "deduction and leverage", nexts[-1] + 16, 19)
        check(Contents(world, fresh, False).inspect(base)[2] == data, "restoration")
    check(all(world.live[p] == n and sha(world.b(p, n)) == hashes[p] for p, n in old.items()), "source")
    check(sha(data) == "63f0bff0c443d81dbc7cae61d64438c7ec42b2cb3abde442ef5bb0772c3bbd32", "logical data")
    print("source guard, sibling alias, incorrect successor and deduction controls passed")
    print("logical data", len(data), sha(data))
    return data


if __name__ == "__main__":
    replay(x.load_image(expected=owner.SHA))
