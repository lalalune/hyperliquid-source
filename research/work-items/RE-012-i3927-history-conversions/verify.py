# SPDX-License-Identifier: MIT
"""RE-012 #3927. Check ownership across #115 history promotion, pruning and demotion."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

NV = runpy.run_path(str(HERE.parent / "RE-012-node115-gossip-nv-execution/replay.py"))
x, words, require = NV["x"], NV["words"], NV["require"]
ARC, CAP, MAX = NV["ARC"], NV["CAP"], NV["MAX"]
# Each history has a separate 80-slot outer ring and an input slice.
KINDS = {"J": (NV["J"], NV["VJ"], 32), "S": (NV["S"], NV["VS"], 64)}
PROMOTE = (0x51545D0, 0x516AA80)
COLLECT = (0x5B841F0, 0x5BA10E0)
NESTED = {0x582E850, 0x521B4D0, 0x51DC470, 0x5B24E80}
CONVERT = {*PROMOTE, *COLLECT, 0x51DF460, 0x51E62A0, 0x4D058C0, 0x4CA84C0,
           0x5BA2B40, 0x5B86610, 0x4F43370, 0x4F3DF30, 0x585AC70, 0x585F400,
           0x4C9D1D0, 0x4C986F0, 0x524AD30, 0x5252730, 0x4F563C0, 0x4F47780,
           0x4C93F20, 0x4C93620, 0x59D4E50, 0x59D20A0}
HEAP = x.HEAP_BASE + 0x14000


def locations(token, kind):
    ring = x.HEAP_BASE + 0x6000 + token * 576
    return ring, ring + (96 if kind == "S" else 336)


def stake(token, weight):
    return bytes([token])*20 + bytes(4) + words(weight)


class History(NV["Worker"]):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = self.real | NV["TREE"] | CONVERT | NESTED
        for va in NESTED:
            del self.calls[va]
        self.slots[0x635DE30] = self.release

    def allocate(self, m):
        size, ptr = m.regs[x.RDI], self.bump
        self.bump += (size+15) & ~15
        require(size > 0 and self.bump <= x.HEAP_BASE + x.HEAP_SIZE, "allocation")
        self.owned[ptr] = size
        self.sizes.append(size)
        m.regs[x.RAX] = ptr

    def release(self, m):
        ptr, size, flags = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        require(flags == 0 and self.owned.pop(ptr, None) == size, "release identity or size")

    def step(self, row):
        if row.va in (*PROMOTE, *COLLECT):
            require(self.r(ARC+16, 1) == 1, "conversion outside lock")
            self.transitions.append([row.va, self.r(self.regs[x.RSI] +
                                                     (24 if row.va in PROMOTE else 64), 8)])
        return super().step(row)

    def make_row(self, kind, key, token, owned):
        ring, leaf = locations(token, kind)
        self.put_bytes(leaf, words(0) + bytes([token])*20)
        self.w(leaf+230, 2, 1)
        if owned:
            self.owned[leaf] = 232
        row = words(key)
        if kind == "S":
            # Weights wrap across the end. The middle physical slot stays unused.
            self.put_bytes(ring+64, stake(token, token))
            self.put_bytes(ring, stake(token+1, token+1000))
            row += words(3, ring, 2, 2)
            if owned:
                self.owned[ring] = 96
        return row + words(leaf, 0, 1)

    def take(self, m):
        super().take(m)
        if self.trace.endswith("r"):
            # Replace the base fixture's opaque tokens before either merge starts.
            for kind, (store, source, stride) in KINDS.items():
                self.owned[store] = CAP * stride
                for i, (key, token) in enumerate(self.initial):
                    slot = store + ((self.head+i) % CAP)*stride
                    self.put_bytes(slot, self.make_row(kind, key, token, True))
                for i, (key, token) in enumerate(self.incoming):
                    self.put_bytes(source + i*stride, self.make_row(kind, key, token, False))
            self.borrowed = self.sources()

    def sources(self):
        data = b"".join(self.raw(src, stride*len(self.incoming)) for _,src,stride in KINDS.values())
        return data + b"".join(self.raw(locations(token, "S")[0], 576) for _, token in self.incoming)

    def read_history(self, kind, addr, store, stride):
        cap, ptr, head, n = unpack("<4Q", self.raw(addr, 32))
        require(head < cap and n == 30 and cap in (CAP, 31), "final ring")
        require((ptr == store) == (cap == CAP), "outer storage")
        self.retained[ptr] = cap*stride
        self.descriptors[kind] = [cap, head]
        result = []
        for i in range(n):
            row = ptr + ((head+i) % cap)*stride
            key = self.r(row, 8)
            leaf, depth, count = unpack("<3Q", self.raw(row+stride-24, 24))
            token = self.r(leaf+8, 1)
            require((depth, count) == (0, 1) and self.r(leaf+230, 2) == 1 and
                    self.raw(leaf+8, 20) == bytes([token])*20, "leaf")
            self.retained[leaf] = 232
            old_ring, old_leaf = locations(token, kind)
            original = token < 88
            require(leaf == old_leaf if original else leaf >= HEAP, "leaf moved or borrowed")
            if kind == "S":
                size, ring, start, length = unpack("<4Q", self.raw(row+8, 32))
                require((size, start, length) == ((3, 2, 2) if original else (2, 0, 2)), "nested shape")
                require(ring == old_ring if original else ring >= HEAP, "stake moved or borrowed")
                self.retained[ring] = size*32
                require(self.raw(ring+start*32, 32) == stake(token, token) and
                        self.raw(ring+((start+1) % size)*32, 32) == stake(token+1, token+1000),
                        "stake contents")
            result.append([key, token])
        return result

    def project(self, n, head, keys):
        self.initial = [[2*i, i+1] for i in range(n)]
        self.incoming = [[key, i+88] for i, key in enumerate(keys)]
        self.head, self.bump = head, HEAP
        self.sizes, self.transitions = [], []
        self.owned, self.retained, self.descriptors = {}, {}, {}
        report = self.case([self.initial, self.initial, 8], [[self.incoming, self.incoming, 9]], head)
        require(self.borrowed == self.sources(), "borrowed buffers changed")
        require(self.owned == self.retained, "live allocation set")
        expected = dict(self.initial)
        for key, token in self.incoming:
            expected.setdefault(key, token)
        rows = [[key, expected[key]] for key in sorted(expected)[-30:]]
        require(report["steps"] == [[rows, rows, 9]] and report["end"] == report["steps"][0],
                "retained rounds")
        promoted = len(expected) > 64
        want = [[va, nrows] for pair in zip(PROMOTE, COLLECT) for va, nrows in zip(pair, (64, 31))]
        require(self.transitions == (want if promoted else []), "conversion order or threshold")
        require(all(cap == (31 if promoted else CAP) for cap, _ in self.descriptors.values()),
                "returned capacity")
        return [n, head, keys, report["end"][1], self.descriptors, self.sizes]


def measure(image):
    worker = History(image)
    cases = [worker.project(n, head, keys)
             for n in (30, 31, 32, 63, 64) for head in (0, 39, 79)
             for keys in ([0], [1], [2*n-2], [MAX], [111], [2*n-1, MAX, 1, 2*n-1])]
    fdes = {}
    for va in sorted({image.fde(pc)[0] for pc in worker.seen}):
        _, end = image.exact_fde(va)
        fdes[hex(va)] = [end-va, sha256(worker.read_code(va, end-va)).hexdigest()]
    return dict(target=x.SHA256, functions=fdes), cases


if __name__ == "__main__":
    check_manifest()
    records, cases = measure(x.load_image())
    for name, text in (("records.json", json.dumps(records, indent=2) + "\n"),
                       ("cases.jsonl", "".join(json.dumps(row, separators=(",", ":"))+"\n" for row in cases))):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)
    print("Node #115", x.SHA256, len(records["functions"]), "FDEs")
    print(len(cases), "worker updates,", sum(row[4]["S"][0] == 31 for row in cases),
          "with promotion and demotion of both histories")
