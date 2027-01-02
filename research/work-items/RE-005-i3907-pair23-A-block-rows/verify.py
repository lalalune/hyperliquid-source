"""Reproduce the #115 block-row vectors from the repository root. Static ELF input only."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import sys

import capstone

if not __debug__:
    raise SystemExit("assertions required")

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
wire = runpy.run_path("research/work-items/RE-005-i3907-wire-encoders-emulation-115/verify.py")
x = wire["x"]
slots = wire["RELATIVE_SLOTS"]
MAX = (1 << 64) - 1
OPTION, VEC_SIZE, VEC_WRITE = 0x5823BC0, 0x5B57470, 0x5B571F0
ENVELOPE, TAG_SIZE, TAG_WRITE = 0x58230C0, 0x542CFC0, 0x542CC40
ROWS_SIZE, ROWS_WRITE = 0x4FB6130, 0x4FB5FB0
ENDS = {
    OPTION: 0x5823DA4, VEC_SIZE: 0x5B5761D, VEC_WRITE: 0x5B5746E,
    ENVELOPE: 0x5823207, TAG_SIZE: 0x542D2BA, TAG_WRITE: 0x542CFC0,
    ROWS_SIZE: 0x4FB6225, ROWS_WRITE: 0x4FB6130,
}
HEADER = "mode kind rows bytes_per_blob number free refuse outcome capacity length hex requests"
FIELDS = [1, 2, 3, 4, 5]


def fixture(builder, kind, count, size, number):
    """Construct two distinct row shapes in the interpreter's private memory."""
    if kind not in ("blob", "envelope"):
        raise ValueError('unknown fixture kind: %r' % (kind,))
    if count > 3:
        raise ValueError('fixture supports at most 3 rows, got %r' % (count,))
    mem = builder.mem
    arg = builder.alloc(64)
    if count < 0:
        assert kind == "blob" and count == -1
        mem.write(arg, 8, 1 << 63)
        return arg
    tagged = kind == "envelope"
    stride = 432 if tagged else 400
    base = builder.alloc(stride * count)
    if tagged:
        mem.put_bytes(arg, struct.pack("<Q32sQQQ", 2, b"\xab" * 32, number, base, count))
    else:
        mem.put_bytes(arg, struct.pack("<QQQ", count, base, count))

    shared = builder.alloc_arc_vec_u8(bytes(j % 256 for j in range(size)))
    empty = builder.alloc_arc_vec_u8(b"")
    for i in range(count):
        dest = base + stride * i
        sig = dict(limbs=[i, 250, 251, 65535, 65536, 2**32 - 1, 2**32, MAX], recovery=255 - i)
        q = dict(wire["make_quorum"](1, 0), fields=FIELDS, hash=bytes([80 + i] * 32).hex())
        if i == 0:
            parent = dict(variant="Quorum", quorum=q)
        else:
            timeout = dict(field=251, quorum=q, votes=[], ring_cap=0, ring_head=0)
            extra = dict(q, hash="71" * 32) if i == 2 else None
            parent = dict(variant="Timeout", certificate=timeout, extra=extra)
        h = wire["make_header"](1, 0, 1970, 1, 1, 125, 251, parent)
        h.update(address=bytes([32 + i] * 20).hex(), hashes=["31" * 32] * i)
        builder.write_block_header(dest, h)
        builder.write_sig_inline(dest + 304, sig)
        blobs = [[empty, shared], [], [shared]][i]
        if tagged:
            mem.put_bytes(dest + 400, bytes([16 + i] * 32))
        ptr = builder.alloc(len(blobs) * (40 if tagged else 8))
        mem.put_bytes(dest + 376, struct.pack("<3Q", len(blobs), ptr, len(blobs)))
        for j, arc in enumerate(blobs):
            if tagged:
                mem.put_bytes(ptr + j * 40, bytes([97 + j] * 32) + struct.pack("<Q", arc))
            else:
                mem.write(ptr + j * 8, 8, arc)
    return arg


class Rig(x.Machine):
    """Permit explicit code ranges, plus allocation, overflow and memory-copy boundaries."""
    def __init__(self, image, poison=0xA5, patches=None):
        super().__init__(image, patches)
        self.rel = image.relative()
        self.real = set(ENDS) | set(wire["ALL_FDES"])
        self.poison = poison
        self.memory.fresh = (bytes([poison]) * x.STACK_SIZE, bytes([poison]) * x.HEAP_SIZE)
        self.memory.statics.update(slots)
        self.memory.statics[wire["IMPORT_MEMCPY_SLOT"]] = wire["MARK_MEMCPY"]
        self.slots = {
            slots[0x64DF480]: self.malloc, slots[0x64DF588]: self.realloc,
            slots[0x64DF498]: self.refused, slots[0x64DF520]: self.overflow,
            wire["MARK_MEMCPY"]: self.memcpy,
        }

    def allocate(self, n):
        self.requests.append(n)
        if self.refuse == len(self.requests):
            return 0
        self.data = self.builder.alloc(n + 16)
        self.capacity = n
        return self.data

    def malloc(self, m):
        assert self.capacity == 0
        m.regs[x.RAX] = self.allocate(m.regs[x.RDI])

    def realloc(self, m):
        ptr, n = m.regs[x.RDI], m.regs[x.RSI]
        assert ptr == self.data and n > self.capacity > 0
        previous = self.capacity
        new = self.allocate(n)
        if new:
            m.memory.copy(new, ptr, previous)
        m.regs[x.RAX] = new

    def refused(self, m):
        assert len(self.requests) == self.refuse
        assert (m.regs[x.RDI], m.regs[x.RSI]) == (1, self.requests[-1])
        raise x.Panicked("refused")

    def overflow(self, m):
        location = m.regs[x.RDI]
        assert location in (0x64B0EF0, 0x64BCB78)
        assert self.image.location(location, self.rel) == wire["PINNED_LOCATIONS"][location]
        raise x.Panicked("overflow")

    @staticmethod
    def memcpy(m):
        dst, src, length = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        if length:
            m.memory.copy(dst, src, length)
        m.regs[x.RAX] = dst

    def sample(self, mode, kind, count, size, number, free=0, refuse=0):
        mem = self.memory
        mem.reset(0x40000)
        self.seen.clear()
        self.requests, self.refuse, self.capacity, self.data = [], refuse, 0, 1
        self.builder = b = wire["Builder"](mem, x.HEAP_BASE + 0x1000, self.poison)
        result, enc = b.alloc(32), b.alloc(40)
        obj = fixture(b, kind, count, size, number)
        env = kind == "envelope"
        wrapper, measure, write = ((ENVELOPE, TAG_SIZE, TAG_WRITE) if env
                                   else (OPTION, VEC_SIZE, VEC_WRITE))
        if mode == "wrap":
            entry = wrapper
            args = {x.RDI: result, x.RSI: obj, x.RDX: 0, x.RCX: 0}
        else:
            # 0x58230c0 spills its pointer before both calls.
            arg = b.alloc(8) if env else obj
            if env:
                mem.write(arg, 8, obj)
            args = {x.RDI: result, x.RSI: arg, x.RDX: enc}
            if mode == "size":
                entry = measure
                mem.put_bytes(enc, struct.pack("<3Q", 0, 0, MAX - free))
            else:
                assert mode == "grow"
                entry = write
                self.capacity = 2 + free
                self.data = b.alloc(self.capacity + 16)
                mem.put_bytes(self.data, b"\xa0\xa1")
                mem.put_bytes(enc, struct.pack("<5Q", 0, 0, self.capacity, self.data, 2))
        try:
            ret = self.run(entry, args)
            assert ret == result and mem.read(result, 8) == 8
            outcome = "ok"
        except x.Panicked as stop:
            outcome, = stop.args
            assert outcome == ("overflow" if mode == "size" else "refused")
        assert b.cursor < x.HEAP_BASE + 0x40000
        if mode == "size":
            assert not self.requests
            return outcome, MAX - free, mem.read(enc + 16, 8), b"", ()
        assert (outcome == "refused") == bool(refuse)
        if mode == "wrap":
            assert (measure in self.seen) == (count >= 0)
            assert (write in self.seen) == (count >= 0 and not refuse)
            if env:
                assert ROWS_SIZE in self.seen and (ROWS_WRITE in self.seen) == (not refuse)
            if refuse:
                assert mem.bytes_at(result, 32) == bytes([self.poison]) * 32
                return outcome, 0, 0, b"", tuple(self.requests)
            address = result + 8
        else:
            address = enc + 16
        cap, ptr, n = struct.unpack("<3Q", mem.bytes_at(address, 24))
        assert cap == self.capacity and ptr == self.data and n <= cap
        if mode == "wrap":
            assert self.requests == [n] and n == cap
        assert mem.bytes_at(ptr + n, cap + 16 - n) == bytes([self.poison]) * (cap + 16 - n)
        return outcome, cap, n, mem.bytes_at(ptr, n), tuple(self.requests)


def fixtures(rig):
    yield "wrap", "blob", -1, 0, 0, 0, 0
    for kind in ("blob", "envelope"):
        for count, n, number in [(0, 0, 0), (1, 0, 250), (1, 250, 251), (2, 251, 65535),
                                 (3, 1, 65536), (3, 251, MAX)]:
            args = (kind, count, n, number if kind == "envelope" else 0)
            yield "wrap", *args, 0, 0
            if count in (0, 3):
                yield "wrap", *args, 0, 1
        args = (kind, 3, 251, MAX if kind == "envelope" else 0)
        for free in (0, 31):
            success = rig.sample("grow", *args, free)
            for refusal in range(len(success[-1]) + 1):
                yield "grow", *args, free, refusal
        length = success[2] - 2
        for free in sorted(set([*range(12), 30, 31, 32, 33, 34, 39, 40, 41, 42, 70, 71, 72, 73,
                                length - 254, length - 253, length - 252, length - 251,
                                length - 250, length - 1, length])):
            yield "size", *args, free, 0


def main():
    image = x.load_image(expected=DIGEST)
    print("RE-005 #3907 #115", DIGEST)
    print("python3 -B research/work-items/RE-005-i3907-pair23-A-block-rows/verify.py")
    rel = image.relative()
    assert all(rel[va] == target for va, target in slots.items())
    assert [(a, k) for a, k, _, _ in image.relocations() if a == 0x64DF508] == [(0x64DF508, 6)]
    # These callers use a TLS segment override outside the shared interpreter subset.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, target, sites in [
        (0x4E49B80, 0x4E49D96, OPTION, [0x4E49C13, 0x4E49CB5]),
        (0x4E452C0, 0x4E454D6, ENVELOPE, [0x4E45353, 0x4E453F5]),
    ]:
        assert image.exact_fde(start) == (start, end)
        found = []
        cursor = start
        for ins in md.disasm(wire["raw_bytes"](image, start, end - start), start):
            assert cursor == ins.address
            cursor += ins.size
            if ins.mnemonic == "call" and ins.bytes[0] == 0xE8:
                if cursor + struct.unpack("<i", ins.bytes[1:])[0] == target:
                    found.append(ins.address)
                    print("caller", hex(start), hex(ins.address), ins.bytes.hex(), hex(target))
        assert cursor == end and found == sites
    for start, end in ENDS.items():
        assert image.exact_fde(start) == (start, end)
        print(hex(start), hex(end), sha256(wire["raw_bytes"](image, start, end - start)).hexdigest())
        for ins in x.decode_range(image, start, end):
            if ins.op == "call":
                print(" ", hex(ins.va), ins.data.hex(), hex(ins.target))
    rig, alt = Rig(image), Rig(image, 0xCC)
    lines = [HEADER.replace(" ", "\t")]
    stats, seen = Counter(), set()
    for case in fixtures(rig):
        outcome, cap, n, data, requests = row = rig.sample(*case)
        seen.update(rig.seen)
        assert row == alt.sample(*case), case
        stats[(case[0], case[1], outcome)] += 1
        lines.append("\t".join(map(str, (*case, outcome, cap, n, data.hex() or "-",
                                        ",".join(map(str, requests)) or "-"))))
    for va in seen.intersection(wire["ALL_FDES"]):
        assert image.exact_fde(va) == wire["ALL_FDES"][va][:2]
    assert set(ENDS) <= seen
    assert len(seen.intersection(wire["ALL_FDES"])) == 29
    print("additional helper starts", " ".join(map(hex, sorted(seen.intersection(wire["ALL_FDES"])))))
    for key, n in sorted(stats.items()):
        print(*key, n)
    for va, old, new in [(0x5823C86, 1, 2), (0x5B572AE, 0x70, 0x71)]:
        assert wire["raw_bytes"](image, va, 1) == bytes([old])
        case = ("wrap", "blob", 1, 251, 0)
        bad = Rig(image, patches={va: new}).sample(*case)[3]
        good = rig.sample(*case)[3]
        assert len(good) == len(bad) and good != bad
        print("mutant", hex(va), "rejected at", next(i for i, p in enumerate(zip(good, bad)) if p[0] != p[1]))
    data = ("\n".join(lines) + "\n").encode()
    path = HERE / "vectors.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print("vectors", len(lines) - 1, sha256(data).hexdigest())


if __name__ == "__main__":
    main()
