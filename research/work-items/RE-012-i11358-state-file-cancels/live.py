"""A live node #115 state made by the target's own state-file reader.

`Live(image, file)` reads the file with 0x422e674 and builds the 0x42c8-byte state
with 0x3c2e860, as RE-009-node115-abci-named-checkpoint does. The heap then moves to
the machine of RE-006-node115-whole-match-call, which follows every call into .text.
`file()` runs the target's writer 0x5480950 on the state."""
import datetime
import importlib.util
import struct
import sys
from pathlib import Path
from unittest.mock import patch

PACKETS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKETS / "RE-006-node115-whole-match-call"))
import replay as r  # noqa: E402

x, require = r.x, r.require


def packet(name):
    spec = importlib.util.spec_from_file_location("live_" + name[6:].replace("-", "_"), PACKETS / name / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


named = packet("RE-009-node115-abci-named-checkpoint")
SIZE, WRITER = 0x42C8, 0x5480950
FROM_STR, ADMIT = 0x1D77EF0, 0x54848E0
r.THREAD = x.HEAP_BASE + 0x200000
RESULT_OK = 0x8000000000000004
hyper = named.hyper
plain = r.base_decode


def decode(read, va):
    """The byte shuffles that the named-checkpoint packet adds, too."""
    raw = bytes(read(va, 5))
    if 0x40 <= raw[1] <= 0x4F:
        raw = raw[:1] + raw[2:]
    if raw[3] >= 0xC0 and raw[:3] in hyper.SHUFFLE_PREFIXES:
        return hyper.h.decode_ext(read, va)
    return plain(read, va)


r.base_decode = decode


class Loaded:
    """What the reader leaves, to start any number of machines from."""

    def __init__(self, image, data):
        require(named.X is x, "one interpreter")
        base = x.decode
        x.decode = plain
        try:
            with patch.object(x, "STACK_SIZE", 0x80000):
                decoded = named.read(reader(image), data)
                require(decoded.exchange is not None and decoded.left == 0, "a complete state")
                self.state, restored = named.restore(image, decoded, named.records())
        finally:
            x.decode = base
        self.end = decoded.heap.next
        self.sizes = dict(decoded.heap.size)
        self.heap = bytes(restored.memory.heap[0x10000 : self.end - x.HEAP_BASE])


def reader(image):
    if not hasattr(image, "reader_115"):
        image.reader_115 = named.setup(image)
    return image.reader_115


class Live(r.World):
    def __init__(self, image, loaded, patches=None):
        super().__init__(image, patches)
        self.step_limit = 20_000_000
        self.asked = set()
        # The dispatcher 0x54a3a00 times some actions: a random one in 50 (0x1562120),
        # or all of a kind. The clock (0x5c842e0) is read for that only.
        self.stand_in(0x1562120, lambda c: c.regs.__setitem__(x.RAX, 0))
        self.stand_in(0x5C842E0, lambda c: (c.regs.__setitem__(x.RAX, 1000), c.regs.__setitem__(x.RDX, 0)))
        self.memory.heap[0x10000 : 0x10000 + len(loaded.heap)] = loaded.heap
        self.live.update(loaded.sizes)
        self.S = self.new(SIZE, loaded.state)

        host = {"clock_gettime": self.clock_gettime, "getenv": self.getenv, "strlen": self.strlen, "open64": self.open64}
        for slot, name in r.imports(image).items():
            if name in host:
                self.slots[slot] = host[name]
            elif slot not in self.slots:
                self.slots[slot] = lambda c, name=name: self.unknown(name)
        self.real.stubs = self.slots.keys() | self.calls.keys()

    def unknown(self, name):
        raise x.Halt("a call of " + name)

    def open64(self, c):
        at = c.regs[x.RDI]
        name = b"".join(iter(lambda n=iter(range(400)): self.b(at + next(n), 1), b"\0"))
        raise x.Halt("open64 of %r" % name)

    def getenv(self, c):
        at = c.regs[x.RDI]
        name = b"".join(iter(lambda n=iter(range(64)): self.b(at + next(n), 1), b"\0"))
        self.asked.add(name.decode())
        c.regs[x.RAX] = 0

    def strlen(self, c):
        at = c.regs[x.RDI]
        c.regs[x.RAX] = next(n for n in range(1 << 16) if self.b(at + n, 1) == b"\0")

    def clock_gettime(self, c):
        self.words(c.regs[x.RSI], 1000, 0)
        c.regs[x.RAX] = 0

    def stand_in(self, at, function):
        self.slots[at] = self.calls[at] = function
        self.real.stubs = self.slots.keys() | self.calls.keys()

    def step(self, row):
        if row.op == "bsr" or row.op in hyper.BYTE_SHUFFLES:
            return hyper.h.HashMachine.step_ext(self, row)
        return super().step(row)

    def file(self):
        cap, top, live, heap = 0x40000, self.top, dict(self.live), bytes(self.memory.heap)
        ser, vec, out, ret = self.zero(0x40), self.zero(24), self.new(cap), self.zero(0x40)
        self.words(vec, cap, out, 0)
        self.words(ser, vec)
        self.memory.put_bytes(ser + 8, bytes.fromhex("0004000100"))
        self.words(ser + 16, self.S)
        self.call(WRITER, (ret, ser + 16, ser))
        require(self.q(ret) == RESULT_OK, "written")
        out = self.b(self.q(vec + 8), self.q(vec + 16))
        self.top, self.live = top, live
        self.memory.heap[:] = heap
        return out

    # Actions, each through #115's own reader and admission.
    def body(self, text):
        """`serde_json::from_str::<Action>`; the value is 0x138 bytes with its tag first."""
        raw = text.encode()
        out = self.zero(0x200)
        self.call(FROM_STR, (out, self.new(len(raw), raw), len(raw)))
        return out

    def admit(self, account, nonce, text, key=None, expiry=None, sender=None):
        """0x54848e0 with the record that signer recovery gives, and the broadcaster of the
        bundle as last argument (`0x58674cf`). The reply is its 128 bytes."""
        full = self.zero(0x180)
        if expiry is not None:
            self.words(full, 1, expiry)
        self.memory.copy(full + 0x10, self.body(text), 0x138)
        self.words(full + 0x148, nonce)
        signer = self.zero(0x90)
        self.memory.put_bytes(signer, struct.pack("<H", 0x1A2))
        for at, who in ((3, account), (0x17, account), (0x2B, key or account)):
            self.memory.put_bytes(signer + at, who)
        out, state = self.zero(0x80), self.new(8, struct.pack("<Q", self.S))
        self.call(ADMIT, (out, state, full, signer, self.new(20, sender or account)))
        return self.b(out, 0x80)


def packed_day(days):
    """chrono's date word: the year, the day of the year and the flags of the year."""
    day = datetime.date(1970, 1, 1) + datetime.timedelta(days)
    leap = day.year % 4 == 0 and (day.year % 100 != 0 or day.year % 400 == 0)
    flags = (0 if leap else 8) | (6, 7, 1, 2, 3, 4, 5)[datetime.date(day.year, 1, 1).weekday()]
    return day.year << 13 | day.timetuple().tm_yday << 4 | flags
