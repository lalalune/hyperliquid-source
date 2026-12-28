"""RE-001 #3914. Follow the two vote key collectors through both quorum predicates."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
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

G = runpy.run_path(str(HERE.parent / "RE-010-node115-exchange-global-vote/verify.py"))
x, check, header = G["x"], G["check"], G["header"]
A, B, STAKE, LIST = 0x28a9b70, 0x5373ab0, 0x36c7f70, 0x14cf1d0
MAX = (1 << 64)-1
KEYS, ADDRS, VOTES, GROUP, RULE = (G["BASE"]+off for off in (0x5e00, 0x6200, 0x6800, 0x6900, 0x6a00))
COLLECTORS = {
    A: {0x22c0240, 0x22bc500, 0x246fa80, 0x24726c0, 0x1cec4a0, 0x1cdcdb0,
        0x26d28e0, 0x26c8910, 0x1cba850},
    B: {0x5b7d220, 0x4d079a0, 0x5246b60, 0x5348cf0, 0x5b70020, 0x4cacd70,
        0x5247710, 0x53f0100, 0x53e5830, 0x4c911d0},
}


def tree(mem, descriptor, width):
    root, height, size = struct.unpack("<3Q", mem.bytes_at(descriptor, 24))
    if root == 0:
        check(size == 0, "null tree")
        return ()
    leaf, offset = {20: (232, 8), 32: (368, 0)}[width]

    def walk(node, level):
        count = mem.read(node+11*width+10, 2)
        check(count <= 11 and level in (0, 1), "fanout")
        for i in range(count+1):
            if level:
                yield from walk(mem.read(node+leaf+8*i, 8), level-1)
            if i < count:
                yield mem.bytes_at(node+offset+width*i, width)

    keys = tuple(walk(root, height))
    check(len(keys) == size, "set length")
    return keys


def ring(mem, descriptor, data, keys, width, wrap):
    n = len(keys)
    capacity = n+2
    head = capacity-1 if n and wrap else 0
    mem.put_bytes(descriptor, struct.pack("<4Q", capacity, data, head, n))
    for i, key in enumerate(keys):
        mem.put_bytes(data+((head+i) % capacity)*width, key)


class Quorum(G["Trace"]):
    def __init__(self, image, patches=None):
        self.live = {}
        super().__init__(image, patches)
        self.real = self.real | {B} | COLLECTORS[A] | COLLECTORS[B]
        self.real |= {0x3bcb550, 0x3dd9480, 0x3d9b3f0, 0x4351de0, 0x4566a90, 0x4371b90}
        self.calls = {}
        allowed = {0x6355830, G["o"].MEMCPY, G["o"].MEMMOVE, G["o"].MEMCMP, 0x64df9f8}
        self.slots = {k: v for k, v in self.slots.items() if k in allowed}
        self.slots[0x635de30] = lambda c: c.release()
        check(image.relative()[0x64df588] == 0x635a7a0, "realloc slot")
        self.memory.statics[0x64df588] = 0x635a7a0
        self.slots[0x635a7a0] = lambda c: c.shrink()
        original = self.memory.bytes_at

        def watch(address, n):
            if GROUP < address+n and address < GROUP+40:
                self.reads.update(range(address-GROUP, address-GROUP+n))
            return original(address, n)

        self.memory.bytes_at = watch

    def allocate(self, size):
        ptr = super().allocate(size)
        self.live[ptr] = size
        return ptr

    def shrink(self):
        ptr, size = self.regs[x.RDI], self.regs[x.RSI]
        check(0 < size <= self.live[ptr], "vector shrink")
        self.live[ptr] = size
        self.regs[x.RAX] = ptr

    def release(self):
        ptr, size, flags = (self.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        check(self.live.pop(ptr) == size, "allocation size")
        check(flags == 0, "free flags")
        self.releases.append([ptr-self.cursor, size])

    def step(self, row):
        if row.va in (STAKE, LIST):
            width = 32 if row.va == STAKE else 20
            val = tree(self.memory, self.regs[x.RDX], width)
            check(val == self.expected[width], "collected keys")
            self.stages.append(width)
            if row.va == LIST:
                check(self.regs[x.RDI] == self.rule and self.regs[x.RSI] == GROUP, "list arguments")
        if row.va == 0x422e0f0:
            rows = G["iterator"](self.memory, self.regs[x.RSI], 40)
            check(rows == self.projection, "weight projection")
        if row.va == LIST+0x30e:
            self.hits = self.regs[x.R10]
        return super().step(row)

    def trial(self, entry, case, tail, wrap, rule):
        which, weights, voters, short, minimum = case
        self.stages, self.releases, self.reads, self.hits = [], [], set(), None
        self.live.clear()
        self.seen.clear()
        self.reset(3 if which == 0 else 0)
        self.rule = rule
        mem = self.memory
        header(mem, G["SNAP"], G["EPOCH"], 1)
        mem.write(G["EPOCH"], 8, 11)
        header(mem, G["EPOCH"]+8, G["ROWS"], len(weights))
        check(len(weights) <= 20 and len(voters) <= 20 and len(short) <= 20, "fixture bounds")
        self.projection = []
        for i in range(len(weights)):
            row = G["ROWS"]+i*104
            mem.put_bytes(row, bytes([i+1])*32)
            items = [weights[i]] if isinstance(weights[i], int) else weights[i]
            check(len(items) <= 3, "stake rows")
            self.projection.append(bytes([1+i])*32+struct.pack("<Q", min(MAX, sum(items))))
            base = G["WEIGHTS"]+128*i
            header(mem, row+32, base, len(items))
            for j, w in enumerate(items):
                mem.put_bytes(base+32*j, bytes([j+1])*24+struct.pack("<Q", w))
        digests = [bytes([i])*32 for i in voters]
        members = self.members[which]
        addresses = addresses_for(members, short)
        self.expected = {32: tuple(sorted(set(digests))), 20: tuple(sorted(set(addresses)))}
        ring(mem, VOTES, KEYS, sorted(digests), 32, wrap)
        ring(mem, VOTES+32, ADDRS, sorted(addresses), 20, wrap)
        mem.copy(GROUP, G["TABLES"][which][-1], 24)
        mem.write(GROUP+24, 8, minimum)
        mem.write(GROUP+32, 8, tail)
        outcome = self.run(entry, {x.RDI: VOTES, x.RSI: G["SNAP"], x.RDX: rule, x.RCX: GROUP})
        check(not self.live and {0x3bcb550, 0x4351de0, 0x422e0f0} <= self.seen, "projection or leak")
        return outcome & 255, self.stages, self.hits, sorted(self.reads), self.releases


def cases():
    for which, n in enumerate((2, 5)):
        for bits in range(1 << n):
            support = [i for i in range(n) if bits >> i & 1]
            for minimum in sorted({0, 1, len(support), len(support)+1, MAX}):
                yield which, [2, 1], [1, 2], support, minimum
        for weights, voters in [([2, 1], [1]), ([3, 1], [1]), ([0, 0], [1, 2]),
                                ([MAX, 1], [1, 2]), ([MAX-1, 1], [1]), ([1], []),
                                ([1], [2]), ([1], [1, 2])]:
            yield which, weights, voters, [0], 1
        for size in (1, 2, 5, 10, 11, 12, 13, 19):
            for minimum in (min(n, size), min(n, size)+1):
                yield which, [1]*size, list(range(1, size+1)), list(range(size)), minimum
        yield which, [[MAX, 1], [0]], [1], [0], 1
        yield which, [[MAX, 1], [1]], [1], [0], 1
        yield which, [[2, 1, 1], [2]], [1], [0], 1
        # Duplicate controls are malformed as map rows. Each set collapses its duplicate.
        yield which, [2, 1], [1, 1], [0], 1
        yield which, [2, 1], [1, 1, 2], [0, 0], 2


def addresses_for(members, short):
    return [members[i] if i < len(members) else bytes([i])*20 for i in short]


def line(members, case):
    which, weights, voters, short, minimum = case
    allowed = members[which]
    parts = [str(w) if isinstance(w, int) else "+".join(map(str, w)) for w in weights]
    return "|".join([",".join(parts), ",".join(map(str, voters)), ",".join(k.hex() for k in allowed),
                     ",".join(k.hex() for k in addresses_for(allowed, short)), str(minimum)])


def controls(image):
    for offset, before, after in ((0x311, 0x18, 0x20), (0x313, 0x93, 0x97)):
        tr = Quorum(image, {LIST+offset: after})
        check(image.blob[image.offset(LIST+offset)] == before, "mutation site")
        for entry in (A, B):
            outcome = tr.trial(entry, (0, [1], [1], [0], 1), MAX, True, 1)
            check(outcome[0] == 0 and outcome[2] == 1, "undetected list mutation")
    print("both callers rejected threshold offset and strictness changes")


def replay(binary=None):
    print("node #115", G["TARGET"])
    image = G["o"].elf.load_image(expected=G["TARGET"])
    tr = Quorum(image)
    data = list(cases())
    inputs = [line(tr.members, case) for case in data]
    if binary:
        answers = subprocess.check_output([binary], input="\n".join(inputs)+"\n", text=True).splitlines()
    else:
        answers = [row[1] for row in json.loads((HERE / "decisions.json").read_bytes())]
    rows = []
    counts, frees = Counter(), 0
    reached = {A: set(), B: set()}
    for index, (case, text, result) in enumerate(zip(data, inputs, answers, strict=True)):
        stake, passed = map(int, result.split())
        choice, weights, ids, voters, minimum = case
        amounts = [w if isinstance(w, int) else min(MAX, sum(w)) for w in weights]
        total = sum(amounts)
        supported = sum(w for i, w in enumerate(amounts, 1) if i in ids)
        hits = len(set(voters) & set(range(len(tr.members[choice]))))
        check(stake == (total <= MAX and 3*supported > 2*total) and
              passed == (stake and hits >= minimum), f"Rust decision {index}")
        baseline = None
        for entry in (A, B):
            for tail, wrap, rule in ((0, False, RULE), (MAX, False, RULE), (MAX, True, RULE), (MAX, True, 1)):
                trial = tr.trial(entry, case, tail, wrap, rule)
                ok, stages, observed, reads, released = trial
                check(ok == passed and stages == ([32, 20] if stake else [32]) and
                      observed == (hits if stake else None), f"stage {index}")
                expected = [*range(16), *range(24, 32)] if stake else []
                check(reads == expected, f"descriptor reads {index}")
                if baseline is None:
                    baseline = trial
                check(trial == baseline, f"collector difference {index}")
                reached[entry].update(tr.seen & COLLECTORS[entry])
                counts[tuple(stages), ok] += 1
                frees += len(released)
        rows.append([sha256(text.encode()).hexdigest(), result, baseline[2], baseline[4]])
    check(reached == COLLECTORS, "collector coverage")
    print(len(data), "inputs", sum(counts.values()), "trials", sorted(counts.items()))
    print(frees, "releases, both callers use the same offsets and sizes")
    print("list stage read bytes 0..15 and 24..31 only")
    controls(image)
    check(json.loads((HERE / "decisions.json").read_bytes()) == rows, "transcript")


if __name__ == "__main__":
    check_manifest()
    replay(*sys.argv[1:])
