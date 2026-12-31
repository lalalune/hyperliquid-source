"""Step the #115 queue push and the unplaced Rust candidate on the same synthetic queues."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

NODE = 0x581AAB0
MODEL = 0x11000000
ENTRY = x.HEAP_BASE + 0x100
INPUT = x.HEAP_BASE + 0x200
COUNTER = x.HEAP_BASE + 0xC00
FIRST = x.HEAP_BASE + 0x1000
START, NEXT, READY, OBSERVED = 0x300, 0x308, 0x310, 0x318
SIZE = 0x320
RELEASED = 1 << 32
ALL = RELEASED - 1
FRESH = bytes([0xA5]) * SIZE


def require(ok, message):
    if not ok:
        raise ValueError(message)


def payload(n):
    return struct.pack("<QQII", COUNTER, 500000+n, 999999999-n, 0xA5F00000 | n)


class AllocationBoundary(Exception):
    """Stop immediately before handle_alloc_error."""


class Producer(x.Machine):
    def __init__(self, image, raw, shared, actor):
        super().__init__(image)
        self.origin = MODEL if raw is not None else NODE
        self.raw = raw
        self.actor = actor
        self.shared = shared
        # Separate register files and stacks. Only the queue heap is shared.
        self.memory.heap = shared.mem.heap
        self.memory.fresh = shared.mem.fresh
        # No link or operand patch. The object reads its zero-displacement
        # slot at the end of the malloc instruction. Both use one allocator.
        loc = self.origin+0x91 if raw is not None else 0x64DF480
        self.memory.statics[loc] = loc
        self.slots[loc] = lambda cpu: cpu.allocate()
        self.cache = shared.cache

    def read_code(self, va, n):
        pos = va - self.origin
        require(0 <= pos < 505, "outside push")
        if self.raw is not None:
            return self.raw[pos:pos+n].ljust(n, b"\x00")
        return super().read_code(va, n)

    def allocate(self):
        require(self.regs[x.RDI] == SIZE, "allocation size")
        self.regs[x.RAX] = 0 if self.shared.refuse else self.shared.new_block()
        self.shared.events["grow"] += 1
        self.shared.log.append(f"A{self.regs[x.RBP]}")

    def step(self, ins):
        off = ins.va - self.origin
        require(0 <= off and ins.next <= self.origin+505, "push instruction")
        q = self.shared
        if off == 0x1BE:
            require(q.refuse and (self.regs[x.RDI], self.regs[x.RSI]) == (8, SIZE), "error boundary")
            raise AllocationBoundary
        # Nested runs complete before the interrupted instruction.
        if off == q.interrupt and not self.entered:
            self.entered = True
            if q.fill and not self.actor:
                for _ in range(q.fill):
                    q.workers[1].enqueue()
            elif self.actor+1 < q.n:
                q.workers[self.actor+1].enqueue()
        if off in (0xBF, 0xE2, 0x106):
            new = self.regs[x.RDX]
            parent = self.regs[x.R12] if off == 0xBF else self.regs[x.RCX if off == 0xE2 else x.RSI]
            require(new in q.live and parent in q.live and new != parent, "link ownership")
            require(q.header(new) == (q.header(parent)[0]+32, 0, 0, 0), "initialized next block")
            require(q.mem.bytes_at(new, START) == FRESH[:START], "slot touched before linking")
        if off in (0x186, 0x199):
            ptr = self.regs[x.RDX]
            bit = self.index % 32
            require(ptr in q.live and not (q.header(ptr)[2] & (1 << bit)), "slot already marked")
            current = q.mem.bytes_at(ptr + bit*24, 24)
            expect = FRESH[:24] if off == 0x186 else FRESH[:16]+payload(self.index)[16:]
            require(current == expect, "payload write order")
        if off == 0x19D:
            block = self.regs[x.RDX]
            slot = self.index % 32
            require(block in q.live and q.header(block)[0] == self.index-slot, "publication block")
            require(not q.header(block)[2] & (1 << slot), "already published")
            require(self.regs[x.RSI] == (1 << slot), "publication mask")
            require(q.mem.bytes_at(block + slot*24, 24) == payload(self.index), "data before publication")
        if off == 0x160:
            old = self.regs[x.R12]
            require(q.header(old)[2] == ALL and q.header(old)[3] == self.watermark, "observed tail")
            require(q.read(ENTRY) != old, "tail pointer before release")
        pc = super().step(ins)
        if off == 0x11:
            self.index = self.regs[x.R14]
            require(self.index == self.want and q.read(ENTRY+8) == self.index+1, "reservation")
        if off == 0x14A:
            self.watermark = self.regs[x.RAX]
            require(self.watermark == q.read(ENTRY+8), "tail observation")
        if off in (0xBF, 0xE2, 0x106, 0x139):
            q.events[(off, self.zf)] += 1
        if off == 0x160:
            require(q.header(old)[2] == ALL | RELEASED, "release flag")
            q.log.append(f"R{q.header(old)[0]}={self.watermark}")
        if off == 0x19D:
            require(q.header(block)[2] & (1 << slot), "new slot not ready")
            q.publications.append(self.index)
            q.log.append(f"P{self.index}")
        q.visited.add(off)
        return pc

    def enqueue(self):
        q = self.shared
        self.entered = False
        self.want = q.read(ENTRY+8)
        ptr = INPUT + self.actor*32
        q.mem.put_bytes(ptr, payload(self.want))
        self.run(self.origin, {x.RDI: ENTRY, x.RSI: ptr})
        require(q.mem.bytes_at(ptr, 24) == payload(self.want), "source changed")


class Queue:
    def __init__(self, image, raw=None):
        self.mem = x.Memory(image)
        self.visited, self.cache = set(), {}
        self.workers = [Producer(image, raw, self, i) for i in range(8)]
        self.totals = Counter()

    def read(self, addr):
        return self.mem.read(addr, 8)

    def header(self, ptr):
        return struct.unpack("<4Q", self.mem.bytes_at(ptr+START, 32))

    def new_block(self):
        addr = FIRST + len(self.live)*0x400
        require(len(self.live) < 48, "unbounded growth")
        self.live.add(addr)
        self.mem.put_bytes(addr, FRESH)
        return addr

    def reset(self, distance, offset, hole=-1, linked=True):
        self.live = set()
        self.events = Counter()
        self.publications = []
        self.log = []
        self.fill = 0
        self.refuse = False
        self.mem.reset(0x10000)
        self.interrupt, self.n = None, 1
        previous = None
        position = distance*32+offset
        for j in range(distance+int(linked)):
            here = self.new_block()
            if previous:
                self.mem.write(previous+NEXT, 8, here)
            mask = ALL if j < distance else (1 << offset)-1
            if j == hole:
                mask ^= 1 << 15
            for bit in range(32):
                if mask & (1 << bit):
                    self.mem.put_bytes(here+bit*24, payload(j*32+bit))
            self.mem.put_bytes(here+START, struct.pack("<4Q", j*32, 0, mask, 0))
            previous = here
        self.mem.put_bytes(ENTRY, struct.pack("<2Q", FIRST, position))
        # The caller has already retained the input. Successful push moves
        # that reference without touching the count. No receiver runs here.
        self.mem.write(COUNTER, 8, 1024)

    def check(self, after, count, tail, observed, hole=-1):
        require(self.read(ENTRY+8) == after, "ticket count")
        require(self.read(COUNTER) == 1024, "unexpected refcount change")
        ptr, seen = FIRST, set()
        for j in range(count):
            require(ptr in self.live and ptr not in seen, "list ownership")
            seen.add(ptr)
            start, link, mask, mark = self.header(ptr)
            require(start == j*32, "block start")
            if j == tail:
                require(self.read(ENTRY) == ptr, "tail position")
            expect = (1 << min(32, max(0, after-start)))-1
            if j == hole:
                expect ^= 1 << 15
            if j < tail:
                expect |= RELEASED
            if j < tail:
                expected = observed[j] if isinstance(observed, list) else observed
                require(mark == expected, "release watermark")
            else:
                require(not mark, "watermark without release")
            require(mask == expect, "slot or release flags")
            for bit in range(32):
                value = payload(start+bit) if mask & (1 << bit) else FRESH[:24]
                require(self.mem.bytes_at(ptr+24*bit, 24) == value, "retained slot or padding")
            ptr = link
        require(not ptr and seen == self.live, "detached block")
        require(all(self.mem.bytes_at(p+SIZE, 32) == bytes([0xA5])*32 for p in seen), "allocation guard")
        self.totals.update(self.events)

    def scheduled(self, off, actors):
        self.interrupt, self.n = off, actors
        self.workers[0].enqueue()


def sequences(q):
    def fill(count):
        for _ in range(count):
            q.workers[0].enqueue()

    def result(name, length):
        require(sorted(q.publications) == list(range(length)), "missing or duplicate message")
        return f"{name}\t{length}\t" + " ".join(q.log)

    for n in range(1, 9):
        q.reset(0, 0)
        fill(32)
        q.scheduled(0xbf, n)
        require(q.publications[32:] == list(range(32+n-1, 31, -1)), "link schedule")
        require(q.events[0xbf, False] == n-1 and q.events[0xe2, False] == max(0, n-2), "first links")
        require(q.events[0x106, False] == max(0, n-2)*max(0, n-3)//2, "link retry loop")
        total = 32*(n+1)
        q.interrupt = None
        fill(total-32-n)
        require(q.events["grow"] == n, "spare blocks lost")
        q.check(total, n+1, n, [32+n]+[32*i+1 for i in range(2, n+1)])
        yield result(f"grow-{n}", total)
    for label, off, watermark in (("before", 0x14a, 34), ("after", 0x14e, 33)):
        q.reset(0, 0)
        fill(32)
        q.scheduled(off, 2)
        q.check(34, 2, 1, watermark)
        yield result(label, 34)
    for d in range(2, 9):
        q.reset(0, 0)
        fill(31)
        # Hold ticket 31 unpublished while later blocks fill.
        q.fill = 32*(d-1)
        q.scheduled(0x17e, 2)
        require(q.read(ENTRY) == FIRST and q.publications[-1] == 31, "unready predecessor")
        require(q.events["grow"] == d-1, "prelinked blocks")
        q.fill = 0
        q.scheduled(0x139, d)
        require(q.events[0x139, True] == d and q.events[0x139, False] == d-1, "tail schedule")
        q.check(33*d, d+1, d, 33*d)
        yield result(f"tail-{d}", 33*d)


def matrix(q):
    n = 0
    for distance in range(6):
        for offset in range(32):
            for hole in range(-1, distance):
                q.reset(distance, offset, hole)
                q.workers[0].enqueue()
                pos = 32*distance+offset
                tail = (hole if hole >= 0 else distance) if distance > offset else 0
                require(q.events["grow"] == 0 and q.events[0x139, True] == tail, "arrival tail count")
                require(q.publications == [pos], "prelinked publication")
                q.check(pos+1, distance+1, tail, pos+1, hole)
                n += 1
    return n

def refusal(q):
    q.reset(1, 0, linked=False)
    prior = q.mem.bytes_at(FIRST, SIZE)
    q.refuse = True
    try:
        q.workers[0].enqueue()
    except AllocationBoundary:
        require(q.read(ENTRY+8) == 33 and q.read(ENTRY) == FIRST, "reservation before refusal")
        require(q.mem.bytes_at(FIRST, SIZE) == prior and not q.publications, "publication on refusal")
        require(q.live == {FIRST} and q.read(COUNTER) == 1024, "refusal ownership")
        return
    raise ValueError("allocation error not reached")


def exercise(image, body):
    q = Queue(image, body)
    log = ("\n".join(sequences(q)) + "\n").encode()
    require(matrix(q) == 672, "matrix size")
    refusal(q)
    expected = {
        "grow": 73, (0xBF, True): 45, (0xBF, False): 28, (0xE2, True): 7,
        (0xE2, False): 21, (0x106, True): 21, (0x106, False): 35,
        (0x139, True): 213, (0x139, False): 28,
    }
    require(q.totals == expected, "allocation and compare-exchange outcomes")
    return log, q.visited


def controls(image, raw):
    # Compiler bytes only. The reference is never patched.
    edits = [
        (0x49, 0x97, 0x93, "tail position"),
        (0x87, 0x20, 0x21, "allocation size"),
        (0xA0, 0x20, 0x10, "initialized next block"),
        (0xD8, 0x20, 0x10, "initialized next block"),
        (0xFC, 0x20, 0x10, "initialized next block"),
        (0x12A, 0xFF, 0xFE, "release watermark"),
        (0x15C, 0x01, 0x00, "release flag"),
        (0x18A, 0x10, 0x08, "payload write order"),
        (0x18F, 0x01, 0x02, "publication mask"),
    ]
    for off, old, new, reason in edits:
        require(raw[off] == old, "control operand")
        data = raw[:off] + bytes([new]) + raw[off+1:]
        q = Queue(image, data)
        try:
            if off == 0x49:
                q.reset(1, 1)
                q.workers[0].enqueue()
                q.check(34, 2, 0, 0)
            else:
                q.reset(1, 0, linked=False)
                q.scheduled(0xbf, 3)
                q.check(35, 4, 1, 35)
        except ValueError as exc:
            require(str(exc) == reason, f"unexpected rejection at {off:#x}: {exc}")
            print(f"rejected +{off:#x}", reason)
        else:
            raise ValueError(f"accepted +{off:#x}")


def run(image, raw):
    log, visited = exercise(image, None)
    other, sites = exercise(image, raw)
    require(log == other and visited == sites, "different queue executions")
    require(len(visited) == 103, "unexpected instruction coverage")
    print("17 schedules, 672 prelinked states and one refusal per side,", len(visited), "instruction offsets")
    print("73 allocations in normal runs. Refusal stops before handle_alloc_error.")
    print("link compare-exchange success/failure 45/28, 7/21, 21/35. Tail 213/28.")
    print("trace", len(log), sha256(log).hexdigest())
    controls(image, raw)
    return log


if __name__ == "__main__":
    from verify import compare, uw, verify_image

    target = uw.load_target()
    code, _ = verify_image(target)
    candidate = (HERE / "candidate.bin").read_bytes()
    require(sha256(candidate).hexdigest() == "35dd12dfe844aa6bcd0c5d569bceb180376086572946898a29a26ba2201bafe5",
            "candidate digest")
    require(compare(candidate, code, True) == 484, "candidate comparison")
    events = run(x.Image(target.data), candidate)
    require(events == (HERE / "blocks.tsv").read_bytes(), "saved channel trace")
