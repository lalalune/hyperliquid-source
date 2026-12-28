# SPDX-License-Identifier: MIT
"""RE-012 #3927. Follow #115's nested stake ring clone and duplicate cleanup."""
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
ARC, S, VS, CAP, STAKES = (NV[k] for k in ("ARC", "S", "VS", "CAP", "STAKES"))
RING, LEAF, HEAP = (x.HEAP_BASE + off for off in (0x6000, 0x7000, 0x8000))
CLONE, SET, DRAIN, DROP = 0x582E850, 0x521B4D0, 0x51DC470, 0x5B24E80
NESTED = {CLONE, SET, DRAIN, DROP}


def key(index):
    return bytes(range(index + 1, index + 21))


class Trace(NV["Worker"]):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        # Replace all four nested call hooks with their actual FDEs.
        self.real = self.real | NESTED
        for va in NESTED:
            del self.calls[va]
        self.slots[0x635DE30] = self.free

    def allocate(self, m):
        size = m.regs[x.RDI]
        require(0 < size <= 64 * 32 and self.bump + size <= x.HEAP_BASE + x.HEAP_SIZE, "allocation")
        self.allocations.append((self.bump, size))
        m.regs[x.RAX] = self.bump
        self.bump += size

    def free(self, m):
        ptr, size, flags = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        require(flags == 0 and (ptr, size) in self.allocations, "sized release")
        self.releases.append((ptr, size))

    def step(self, row):
        if row.va in NESTED:
            self.sites.append(self.r(self.regs[x.RSP], 8) - 5)
        return super().step(row)

    def project(self, cap, head, live, count):
        self.memory.reset()
        self.trace, self.bump = "", HEAP
        self.sites, self.allocations, self.releases = [], [], []
        self.put_bytes(ARC + 16, words(1, CAP, S, 0, 0))
        self.put_bytes(LEAF, words(0) + b"".join(key(i) for i in range(count)))
        self.w(LEAF + 230, 2, count)
        self.put_bytes(RING, bytes([255]) * (32 * cap))
        weights = [0 if i == 0 else (1 << 64) - i for i in range(live)]
        for i, weight in enumerate(weights):
            self.put_bytes(RING + ((head + i) % cap) * 32, key(i) + bytes(4) + words(weight))
        # A conflicting empty second snapshot must lose even on a wrapped first row.
        first = words(11, cap, RING if cap else 8, head, live, LEAF if count else 0, 0, count)
        duplicate = words(11, 0, 8, 0, 0, 0, 0, 0)
        self.put_bytes(VS, first + duplicate)
        before = self.raw(VS, LEAF + 232 - VS)
        self.run(STAKES, {x.RDI: ARC + 24, x.RSI: VS, x.RDX: 2})
        require(before == self.raw(VS, len(before)), "borrowed source changed")
        require(self.raw(ARC + 24, 32) == words(CAP, S, CAP-1, 1), "outer insert")
        row = self.raw(S + 64 * (CAP-1), 64)
        round_, size, ptr, start, n, root, depth, keys = unpack("<8Q", row)
        require((round_, size, start, n, keys) == (11, live, 0, live, count), "retained descriptor")
        require(ptr == (HEAP if live else 8), "ring storage")
        require(root == (HEAP + 32 * live if count else 0), "validator storage")
        if count:
            require(depth == 0 and self.r(root + 230, 2) == count and
                    self.raw(root + 8, count * 20) == self.raw(LEAF + 8, count * 20), "set leaf")
        copied = []
        for i, weight in enumerate(weights):
            p = ptr + 32 * i
            require(self.raw(p, 20) == key(i) and self.r(p + 24, 8) == weight, "live row")
            copied.append([self.r(p, 1), self.r(p + 24, 8)])
        sizes = ([32*live] if live else []) + ([232] if count else [])
        require([n for _, n in self.allocations] == sizes * 2, "clone sizes")
        require(self.releases == self.allocations[len(sizes):], "temporary ownership")
        sites = [0x5AD02BB] + ([0x5AD03A2] if count else []) + [0x5AD0329]
        sites += ([0x5AD0534] if count else []) + [0x5AD01DB] + [0x5B24F86] * (count+1)
        require(self.sites == sites, "nested call order")
        return [cap, head, live, count, size, start, copied]


def measure(image):
    m = Trace(image)
    cases = [m.project(cap, head, live, count)
             for cap in (0, 1, 2, 3, 5, 8)
             for head in range(max(cap, 1)) for live in range(cap+1) for count in (0, 1, 11)]
    for cap, head, live in ((31, 29, 29), (64, 63, 2), (64, 3, 64)):
        cases.append(m.project(cap, head, live, 11))
    records = {}
    for va in sorted({image.fde(pc)[0] for pc in m.seen}):
        _, end = image.exact_fde(va)
        records[hex(va)] = [end - va, sha256(m.read_code(va, end - va)).hexdigest()]
    return dict(target=x.SHA256, functions=records), cases


if __name__ == "__main__":
    check_manifest()
    records, cases = measure(x.load_image())
    for name, text in (("records.json", json.dumps(records, indent=2) + "\n"),
                       ("cases.jsonl", "".join(json.dumps(c, separators=(",", ":")) + "\n" for c in cases))):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)
    print("Node #115", x.SHA256, len(records["functions"]), "FDEs")
    print(len(cases), "cases,", sum(h+n > c for c,h,n,*_ in cases), "wrapped,",
          sum(n == 0 for _,_,n,*_ in cases), "empty")
