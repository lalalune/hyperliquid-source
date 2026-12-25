"""Interpreted #115 entry points for the messages of one live connection.

The pinned ELF is read as data by tools/x86_115.py and never executed. Every function in REAL runs as
#115 code. Allocation, release, in-place shrink, memcpy/memmove/memcmp and the clock are scripted.
"""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402


def sibling(name, packet, file):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# compare.py checks the digest of the client reply harness before importing it.
CERT = sibling("i11360_certificates", "RE-012-i11360-client-certificate-maps", "compare.py")
LISTENER = sibling("i3911_listener_writer", "RE-012-i3911-listener-writer-replay", "verify.py")
WRITER, READER = LISTENER.W, LISTENER.R

# release of a partly built block, proof or certificate after a later field fails
PARTIAL_DROPS = {0x4FB64C0, 0x4F34080, 0x59532F0}
# name -> (cache wrapper, selector, codec)
GREETING_WRITE = (0x5860F30, 0x4E454E0, 0x58235D0)
GREETING_READ = (0x2700010, None, 0x2CE1590)
REPLY_WRITE = (0x2700CC0, None, 0x232B860)
REPLY_READ = (0x5860CD0, 0x4E483D0, 0x5821AA0)
STREAM_WRITE = (0x5861530, 0x4E45C50, 0x5823480)
STREAM_READ = (0x5860BB0, 0x4E49490, 0x4EFF5F0)
REQUEST_WRITE = (0x5861830, 0x4E481B0, 0x58241F0)
REQUEST_READ = (0x5860970, 0x4E4A1E0, 0x5AAC6A0)
RESPONSE_WRITE = (0x58616B0, 0x4E47F90, 0x5822F70)
RESPONSE_READ = (0x58606F0, 0x4E465A0, 0x5AAC7C0)

CLOCK = 0x5C842E0
ALLOC, ALLOC_BYTES, FREE, SHRINK = 0x6355830, 0x6355900, 0x635DE30, 0x635A7A0
DROP_BLOCK = 0x5A8D7C0  # last-owner release of the decoded block, reached only when its attachments fail
SLOT_TARGETS = {0x64DF480: ALLOC, 0x64DF598: ALLOC_BYTES, 0x64DF4A0: FREE, 0x64DF588: SHRINK,
                0x64E4F98: DROP_BLOCK}
GLOBS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DFB50: "memcmp"}

REAL = (set(CERT.base.HELPERS) | CERT.EXTRA | {CERT.base.READ, CERT.base.WRITE, 0x5C84210}
        | {va for entry in (GREETING_WRITE, GREETING_READ, REPLY_WRITE, REPLY_READ, STREAM_WRITE, STREAM_READ,
                            REQUEST_WRITE, REQUEST_READ, RESPONSE_WRITE, RESPONSE_READ) for va in entry if va}
        # sizing pass and writer of each value
        | {0x4FB5AE0, 0x4FB5CE0, 0x5AAA740, 0x5AAAB70, 0x5AAAC40, 0x2CD6AA0, 0x2CD6DE0}
        # sizing helpers for block, header, parent, certificates, votes and attachments
        | {0x58220E0, 0x5822B90, 0x58292C0, 0x5967F70, 0x5967290, 0x58223A0, 0x4ECACB0, 0x5822370,
           0x58275B0, 0x59668D0, 0x4DE6670, 0x58267A0, 0x4E05550, 0x5B56F70}
        # listener u32 reader, byte vector reader, optional attachment reader
        | {0x2CD79C0, 0x5B56950, 0x4E052F0} | PARTIAL_DROPS)

OUT, REF, CONFIG = X.HEAP_BASE, X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200
VALUE, SRC, BUMP = X.HEAP_BASE + 0x400, X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x40000
NICHE = 1 << 63


class Native:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = X.Machine(image, patches)
        m.step_limit = 3_000_000
        relative, got = image.relative(), image.named[".got"]
        m.memory.statics = {slot: target for slot, target in relative.items()
                            if got["address"] <= slot < got["address"] + got["size"]}
        for slot, target in SLOT_TARGETS.items():
            if relative.get(slot) != target:
                raise X.EvidenceError("slot %#x" % slot)
        names = dict(READER.Run.glob_names(self))
        for slot, name in GLOBS.items():
            if names.get(slot) != name:
                raise X.EvidenceError("slot %#x is %r" % (slot, names.get(slot)))
            m.memory.statics[slot] = 0xF0000000 + slot
        m.real = frozenset(REAL)
        m.calls = {CLOCK: self.now}
        m.slots = {ALLOC: self.malloc, ALLOC_BYTES: self.byte_alloc, FREE: self.free, SHRINK: self.shrink,
                   DROP_BLOCK: self.drop_block,
                   0xF0000000 + 0x64DF508: self.memcpy, 0xF0000000 + 0x64DF568: self.memcpy,
                   0xF0000000 + 0x64DFB50: self.memcmp}
        self.reset()

    def reset(self):
        self.m.memory.reset()
        self.cursor, self.live, self.allocs, self.frees, self.dropped = BUMP, {}, [], [], 0

    # scripted boundaries
    def now(self, m):
        m.keep_rdx = True
        m.regs[X.RAX], m.regs[X.RDX] = 1000, 0

    def take(self, size):
        if not 0 < size < 1 << 24:
            raise X.Halt("allocation of %d" % size)
        at, self.cursor = self.cursor, (self.cursor + size + 15) & ~15
        if self.cursor > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("interpreter heap exhausted")
        self.live[at] = size
        self.allocs.append(size)
        return at

    def malloc(self, m):
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def byte_alloc(self, m):
        if m.regs[X.RDI] != 1:
            raise X.Halt("byte allocation count")
        m.regs[X.RAX] = self.take(m.regs[X.RSI])

    def free(self, m):
        if self.live.pop(m.regs[X.RDI], None) != m.regs[X.RSI]:
            raise X.Halt("release of an unknown owner or size")
        self.frees.append(m.regs[X.RSI])

    def shrink(self, m):
        owner, size = m.regs[X.RDI], m.regs[X.RSI]
        if not 0 < size <= self.live.get(owner, 0):
            raise X.Halt("resize is not an in-place shrink")
        self.live[owner] = size
        m.regs[X.RAX] = owner

    def drop_block(self, m):
        owner = m.memory.read(m.regs[X.RDI], 8)
        if self.live.get(owner) != 0x368 or m.memory.read(owner, 8):
            raise X.Halt("block release")
        self.dropped += 1

    def memcpy(self, m):
        if m.regs[X.RDX]:
            m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def memcmp(self, m):
        a, b = (m.memory.bytes_at(m.regs[r], m.regs[X.RDX]) for r in (X.RDI, X.RSI))
        m.regs[X.RAX] = ((a > b) - (a < b)) & 0xFFFFFFFF

    # entry points
    def encode(self, entry, value):
        """Wrapper call with selector 0. Returns the Vec bytes; checks the sizing pass against the length."""
        first = len(self.allocs)
        self.m.run(entry[0], {X.RDI: OUT + 0x80, X.RSI: value, X.RDX: 0})
        cap, at, length = struct.unpack("<3Q", self.m.memory.bytes_at(OUT + 0x80, 24))
        if entry is GREETING_WRITE:
            expected = [3]  # fixed capacity, no sizing pass
        else:
            expected = [length]
        if self.allocs[first:] != expected or cap != expected[0]:
            raise X.Halt("sizing pass %r differs from %d encoded bytes" % (self.allocs[first:], length))
        return self.m.memory.bytes_at(at, length)

    def decode(self, entry, body, limit):
        """Wrapper call with selector 0. Leaves the raw result at OUT."""
        if SRC + len(body) > BUMP:
            raise X.Halt("fixture too large")
        self.m.memory.put_bytes(SRC, body)
        self.m.run(entry[0], {X.RDI: OUT, X.RSI: SRC, X.RDX: len(body), X.RCX: limit, X.R8: 0,
                              X.R9: CONFIG}, stack=(0,))

    def codec(self, entry, body, limit):
        """Codec call on a budgeted slice reader; returns (charged, bytes left)."""
        ctx = OUT + 0x180
        self.m.memory.put_bytes(SRC, body)
        self.m.memory.put_bytes(ctx, struct.pack("<5Q", 1, limit, SRC, len(body), 0))
        self.m.run(entry[2], {X.RDI: OUT, X.RSI: ctx})
        cursor, left, charged = struct.unpack("<3Q", self.m.memory.bytes_at(ctx + 16, 24))
        if cursor + left != SRC + len(body):
            raise X.Halt("reader cursor")
        return charged, left

    def error(self, at):
        """Name the DecodeError at `at` from its tag and that tag's fields."""
        get = lambda off, width=8: self.m.memory.read(at + off, width)
        text = lambda ptr, n: self.m.memory.bytes_at(ptr, n).decode()
        tag = get(0, 1)
        if tag == 0:
            return "short:%d" % get(8)
        if tag == 1:
            return "bytes"  # byte vector length above the bytes left in the slice
        if tag == 2:
            return "limit"
        if tag == 3:
            return "integer:%d:%d" % (get(1, 1), get(2, 1))
        if tag == 5:
            mode, low, high = struct.unpack("<QII", self.m.memory.bytes_at(get(24), 16))
            if mode:
                raise X.Halt("variant list")
            return "variant:%d:%d:%d:%s" % (get(4, 4), low, high, text(get(8), get(16)))
        if tag == 8:
            return "bool:%d" % get(1, 1)
        raise X.Halt("decode error tag %d" % tag)

    def failed(self):
        tag = self.m.memory.read(OUT, 1)
        return None if tag == 0x12 else self.error(OUT)


def fde_rows(image, entries):
    for entry in sorted(entries):
        start, end = image.exact_fde(entry)
        at = image.offset(start)
        yield start, end, hashlib.sha256(image.blob[at:at + end - start]).hexdigest()
