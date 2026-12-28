#!/usr/bin/env python3
"""RE-010 #3919: the global vote `l` (word 30) of node #115 replaces the set of Main's markets at their open interest cap.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each vote runs through
the three vote_global.rs handlers 0x28cd7a0, 0x538cd30 and 0x5397b50 from entry to return, with every callee of the
target below them. The hooks are the allocator, memcpy and the hash seeds. The whole state is compared before and after.

    python3 -B research/work-items/RE-010-i3919-cap-markets-vote/verify.py [--write]
"""

import argparse
import hashlib
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("switch_votes", HERE.parent / "RE-011-i3917-bridge-switch-votes/verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
x, H = V.x, V.H
words = H.words

WORD = 30
# handler: its jump table, the arm, the registry of DEXes in the exchange
LAYOUTS = {"A": (0x28CD7A0, 0x5FC024, 0x28CF7B7, 0x7C0), "B": (0x538CD30, 0x92246C, 0x538EDDB, 0x7C0),
           "C": (0x5397B50, 0x9226B4, 0x5399BFB, 0x1330)}
SEEDS = 0x1560A40
SPOT, ROW, NAME, UNIVERSE, AT_CAP = 0x90, 0x510, 0x378, 0x10, 0x3D0
# The arm of 0x28cd7a0 and the resolver of an asset, for the turned jumps.
SPANS = ((0x28CF7B7, 0x28CFA61), (0x28D4917, 0x28D49E2), (0x28D504C, 0x28D509B), (0x28D5B42, 0x28D5CFD),
         (0x24A44B0, 0x24A4560), (0x46AAC00, 0x46AAE2E))
NICHE = 1 << 63
OUT, VOTE, S, S_SIZE, ARENA = (x.HEAP_BASE + 0x80, x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x1000, 0x6000,
                               x.HEAP_BASE + 0x8000)
USED = 0x100000
FAIL_DETAIL = (0x64, 0x65)                    # the other refusals leave the word at +8 unset


class Text:
    """Every function of the text section except the hooks."""

    def __init__(self, hooks):
        self.hooks = hooks

    def __contains__(self, target):
        return target not in self.hooks and 0x1419300 <= target < 0x63F0000


class Rig(H.Rig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        keep = {image.relative()[H.ALLOC_SLOT]: self.alloc, image.relative()[H.DEALLOC_SLOT]: self.dealloc,
                SEEDS: self.seeds}
        self.calls = dict(keep)
        self.slots = {at: hook for at, hook in self.slots.items() if at >= x.MARK_BASE} | keep
        for slot, name in H.T.PANICS.items():
            self.slots[image.relative()[slot]] = self.panic(name)
        self.real = Text({**self.calls, **self.slots})
        self.step_limit = 5_000_000

    def seeds(self, m):
        m.regs[x.RAX], m.regs[x.RDX] = 1, 2

    def begin(self):
        self.memory.reset(USED)
        self.arena, self.live = ARENA, {}

    def take(self, size):
        at, self.arena = self.arena, self.arena + (size + 31 & ~15)
        if self.arena > x.HEAP_BASE + USED:
            raise x.Halt("hook arena exhausted")
        self.live[at] = size
        return at

    def btree(self, keys, width):
        """The words {root, height, length} of a BTreeSet of integers. Nodes hold at most 11 keys."""
        tail, edges = (8 + 11 * width + 3) & ~1, (8 + 11 * width + 4 + 7) & ~7
        tail = 8 + 11 * width
        if not keys:
            return words(0, 0, 0)

        def node(part, height):
            at = self.take(edges + (96 if height else 0))
            self.memory.write(at, 8, 0)
            if height == 0:
                mine, below = part, []
            else:
                size = 12 ** height - 1       # the keys of a full child
                mine, below, start = [], [], 0
                while len(part) - start > size:
                    below.append(part[start:start + size])
                    mine.append(part[start + size])
                    start += size + 1
                below.append(part[start:])
            for index, key in enumerate(mine):
                self.memory.write(at + 8 + width * index, width, key)
            self.memory.write(at + tail + 2, 2, len(mine))
            for index, keys_below in enumerate(below):
                child = node(keys_below, height - 1)
                self.memory.write(child, 8, at)
                self.memory.write(child + tail, 2, index)
                self.memory.write(at + edges + 8 * index, 8, child)
            return at

        height = 0
        while len(keys) >= 12 ** (height + 1):
            height += 1
        return words(node(keys, height), height, len(keys))

    def members(self, at):
        root, height, count = struct.unpack("<3Q", self.memory.bytes_at(at, 24))

        def walk(node, level):
            length = self.memory.read(node + 0x62, 2)
            for index in range(length + 1):
                if level:
                    yield from walk(self.memory.read(node + 0x68 + 8 * index, 8), level - 1)
                if index < length:
                    yield self.memory.read(node + 8 + 8 * index, 8)

        found = list(walk(root, height)) if root else []
        if len(found) != count or found != sorted(set(found)):
            raise x.Halt("the stored set is not one")
        return found

    def vote(self, name, case):
        """(status, detail, the set afterwards). Another change of the state stops the run."""
        handler, _, _, registry = LAYOUTS[name]
        dexes, pairs, before, assets = case
        self.begin()
        mem = self.memory
        state = bytearray(b"\x5a" * S_SIZE)
        state[SPOT:SPOT + 0x300] = bytes(0x300)
        pair_at = self.take(32 * pairs + 1)
        mem.put_bytes(pair_at, b"".join(words(at + 1, 0, 0x5A, 0x5A) for at in range(pairs)))
        state[SPOT:SPOT + 24] = words(pairs, pair_at, pairs)
        rows = self.take(ROW * len(dexes) + 1)
        for at, count in enumerate(dexes):
            row = bytearray(b"\x5a" * ROW)
            row[UNIVERSE:UNIVERSE + 8] = words(count)
            row[NAME:NAME + 8] = words(NICHE if at == 0 else 3)
            if at == 0:
                row[AT_CAP:AT_CAP + 24] = self.btree(before, 8)
            mem.put_bytes(rows + ROW * at, bytes(row))
        state[registry:registry + 24] = words(len(dexes), rows, len(dexes))
        mem.put_bytes(S, bytes(state))
        outside = mem.bytes_at(pair_at, 32 * pairs), mem.bytes_at(rows, ROW * len(dexes))
        fixed = set(self.live) - self.nodes(rows + AT_CAP)
        mem.put_bytes(VOTE, words(WORD) + self.btree(assets, 4))
        mem.put_bytes(OUT, bytes(0x70))
        self.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        status, detail = mem.read(OUT, 2), mem.read(OUT + 8, 8)
        after = self.members(rows + AT_CAP)
        if set(self.live) != fixed | self.nodes(rows + AT_CAP):
            raise x.Halt("the vote leaks or frees a block")
        now = bytearray(mem.bytes_at(rows, ROW * len(dexes)))
        now[AT_CAP:AT_CAP + 24] = outside[1][AT_CAP:AT_CAP + 24]
        if mem.bytes_at(S, S_SIZE) != bytes(state) or (mem.bytes_at(pair_at, 32 * pairs), bytes(now)) != outside:
            raise x.Halt("the vote changed something else")
        return status, detail if status in FAIL_DETAIL else None, after

    def nodes(self, at):
        root, height, _ = struct.unpack("<3Q", self.memory.bytes_at(at, 24))

        def walk(node, level):
            yield node
            if level:
                for index in range(self.memory.read(node + 0x62, 2) + 1):
                    yield from walk(self.memory.read(node + 0x68 + 8 * index, 8), level - 1)

        return set(walk(root, height)) if root else set()


def cases():
    """(assets of each DEX, spot pairs, Main's set before, the voted assets in the order of the set)"""
    one, two = (3,), (3, 2)
    for before in ([], [1], [0, 2]):
        for assets in ([], [0], [2], [0, 1, 2]):
            yield one, 0, before, assets
    # One asset of each range, its neighbours, and two DEXes.
    for dexes in (one, two):
        for asset in (3, 9_999, 10_000, 10_001, 10_002, 109_999, 110_000, 110_001, 110_002, 119_999, 120_000,
                      99_999_999, 100_000_000, 100_000_001, 100_000_002, 100_000_010, (1 << 32) - 1):
            yield dexes, 2, [1], [asset]
    # The first refusal in the order of the set is the answer, and nothing is stored before it.
    for assets in ([0, 3, 10_000], [0, 10_000, 110_000], [1, 10_002, 110_000], [2, 110_000, 110_002],
                   [110_001, 100_000_000], [0, 1, 110_000]):
        yield two, 2, [1], assets
    for count in (12, 40, 200):
        yield (200,), 0, list(range(0, 200, 7)), list(range(200))[:count]
    yield (9_999,), 0, [5], list(range(0, 9_999, 3))
    yield (3,), 0, [1], list(range(10_000))
    yield (3,), 0, [1], list(range(10_001))


CASES = list(cases())


def run(rig, name, rows=CASES):
    out = []
    for case in rows:
        try:
            out.append(rig.vote(name, case))
        except (x.Halt, x.Panicked) as stop:
            out.append((0, "stopped: %s" % stop, []))
    return out


def text(values):
    """Runs of one step are written as first..last/step."""
    if len(values) > 12 and len({b - a for a, b in zip(values, values[1:])}) == 1:
        return "%d..%d/%d" % (values[0], values[-1], values[1] - values[0])
    return ",".join(map(str, values)) or "-"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    for name, (handler, table, arm, _) in LAYOUTS.items():
        if H.table_target(image, table, WORD - 20) != arm:
            raise SystemExit("%s: another arm" % name)
        print("%s %#x..%#x: word %d at %#x" % (name, *image.exact_fde(handler), WORD, arm))
    rig = Rig(image)
    results = {name: run(rig, name) for name in LAYOUTS}
    for name, rows in results.items():
        for case, a, b in zip(CASES, results["A"], rows):
            if a != b or not a[0]:
                raise SystemExit("%s: %s %s %s" % (name, str(case)[:200], a[:2], b[:2]))
    table = "dexes\tpairs\tbefore\tvote\tstatus\tdetail\tafter\n" + "".join(
        "%s\t%d\t%s\t%s\t%x\t%s\t%s\n" % (text(dexes), pairs, text(before), text(assets), status,
                                           "-" if detail is None else detail, text(after))
        for (dexes, pairs, before, assets), (status, detail, after) in zip(CASES, results["A"]))
    path = HERE / "oracle.tsv"
    if args.write:
        path.write_text(table, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != table:
        raise SystemExit("oracle.tsv differs from the interpreted target bytes")
    counts = {}
    for status, _, _ in results["A"]:
        counts[status] = counts.get(status, 0) + 1
    print("oracle.tsv rows", len(CASES), "sha256", hashlib.sha256(table.encode()).hexdigest())
    print("the three handlers agree:", " ".join("%#x=%d" % row for row in sorted(counts.items())))
    # The long votes are left out here.
    short = [(case, got) for case, got in zip(CASES, results["A"]) if len(case[3]) < 100]
    sites = [row for span in SPANS for row in H.jcc_sites(image, *span)]
    killed = 0
    for row in sites:
        turned = Rig(image, H.flip(image, row))
        turned.step_limit = 200_000
        changed = sum(a != b for (_, a), b in zip(short, run(turned, "A", [case for case, _ in short])))
        killed += changed > 0
        print("turned around %#x: %d rows change" % (row.va, changed))
    print("%d/%d turned jumps change a row" % (killed, len(sites)))


if __name__ == "__main__":
    main()
